"""
Secure outbound webhook delivery for OSHA.

This module provides the worker-level boundary for delivering
signed webhook events to external HTTPS endpoints.

Security controls:

- HTTPS is required.
- Destination hostnames are resolved before connection.
- Loopback, private, link-local, multicast, reserved, and
  unspecified IP addresses are rejected by default.
- Redirects are disabled by default.
- DNS is resolved again for every delivery attempt.
- Request and response sizes are bounded.
- Network timeouts are bounded.
- The exact serialized request bytes are signed and sent.
- Raw request and response bodies are not returned as delivery
  evidence.
- Error messages are sanitized.
- Retries use bounded exponential backoff with jitter.

Important:

Application-level DNS validation cannot completely eliminate
DNS rebinding and time-of-check/time-of-use problems because
the HTTP client may resolve the hostname again while opening
the connection.

For production, route webhook traffic through a controlled
outbound proxy or egress gateway that independently enforces
the same destination policy at connection time.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import random
import socket
import time
from dataclasses import dataclass
from datetime import UTC
from datetime import datetime
from datetime import timedelta
from typing import Any
from typing import Protocol
from urllib.parse import urlsplit
from uuid import UUID

import httpx

from ..exceptions import SettingsOperationNotAllowedError
from ..exceptions import SettingsValidationError
from .signing import WebhookSigningManager
from .signing import WebhookSigningSecretStore
from .signing import WebhookSignature
from .signing import build_webhook_signature_headers


# ============================================================
# Limits
# ============================================================

DEFAULT_MAX_REQUEST_BYTES = 1_048_576
DEFAULT_MAX_RESPONSE_BYTES = 262_144

DEFAULT_CONNECT_TIMEOUT_SECONDS = 5.0
DEFAULT_READ_TIMEOUT_SECONDS = 15.0
DEFAULT_WRITE_TIMEOUT_SECONDS = 15.0
DEFAULT_POOL_TIMEOUT_SECONDS = 5.0

DEFAULT_USER_AGENT = "OSHA-Webhook-Delivery/1.0"

MAX_REDIRECTS = 0


# ============================================================
# Delivery Request
# ============================================================


@dataclass(frozen=True, slots=True)
class WebhookDeliveryRequest:
    """Input supplied to the outbound delivery worker."""

    tenant_id: UUID

    webhook_id: UUID

    delivery_id: UUID

    event_id: str

    event_type: str

    endpoint_url: str

    payload: dict[str, Any]

    signing_credential_id: UUID

    signing_secret_reference: str

    signing_secret_hash: str

    retry_policy: dict[str, Any]

    attempt: int = 1

    correlation_id: str | None = None


# ============================================================
# Delivery Result
# ============================================================


@dataclass(frozen=True, slots=True)
class WebhookDeliveryResult:
    """
    Sanitized delivery outcome.

    Raw response content is not included.
    """

    webhook_id: UUID

    delivery_id: UUID

    state: str

    attempt: int

    request_body_hash: str

    signing_credential_id: UUID

    response_status: int | None

    latency_ms: int | None

    response_body_hash: str | None

    response_body_bytes: int | None

    next_attempt_at: datetime | None

    delivered_at: datetime | None

    error_code: str | None

    error_message: str | None


# ============================================================
# Destination Resolution
# ============================================================


@dataclass(frozen=True, slots=True)
class ResolvedWebhookDestination:
    """Validated destination and its resolved IP addresses."""

    url: str

    host: str

    port: int

    addresses: tuple[
        ipaddress.IPv4Address
        | ipaddress.IPv6Address,
        ...,
    ]


class WebhookDnsResolver(Protocol):
    """Asynchronous hostname resolution interface."""

    async def resolve(
        self,
        *,
        host: str,
        port: int,
    ) -> tuple[
        ipaddress.IPv4Address
        | ipaddress.IPv6Address,
        ...,
    ]:
        ...


class SystemWebhookDnsResolver:
    """
    Resolve hostnames through the operating system resolver.

    Production deployments should combine this with controlled
    network egress enforcement.
    """

    async def resolve(
        self,
        *,
        host: str,
        port: int,
    ) -> tuple[
        ipaddress.IPv4Address
        | ipaddress.IPv6Address,
        ...,
    ]:
        loop = asyncio.get_running_loop()

        try:
            records = await loop.getaddrinfo(
                host,
                port,
                family=socket.AF_UNSPEC,
                type=socket.SOCK_STREAM,
                proto=socket.IPPROTO_TCP,
            )

        except socket.gaierror as error:
            raise SettingsValidationError(
                field="endpoint_url",
                message=(
                    "Webhook destination hostname could "
                    "not be resolved."
                ),
                code="WEBHOOK_DNS_RESOLUTION_FAILED",
            ) from error

        addresses: set[
            ipaddress.IPv4Address
            | ipaddress.IPv6Address
        ] = set()

        for record in records:
            socket_address = record[4]

            if not socket_address:
                continue

            raw_address = socket_address[0]

            try:
                address = ipaddress.ip_address(
                    raw_address
                )

            except ValueError:
                continue

            addresses.add(
                address
            )

        if not addresses:
            raise SettingsValidationError(
                field="endpoint_url",
                message=(
                    "Webhook destination did not resolve "
                    "to a usable IP address."
                ),
                code="WEBHOOK_DNS_NO_ADDRESSES",
            )

        return tuple(
            sorted(
                addresses,
                key=str,
            )
        )


# ============================================================
# Destination Policy
# ============================================================


class WebhookDestinationPolicy:
    """
    Validate outbound webhook destinations.

    Public addresses are required by default.

    When private destinations are needed, permit them through a
    tightly controlled deployment-specific allowlist and an
    enforced outbound proxy rather than setting a broad
    allow_private_networks flag.
    """

    def __init__(
        self,
        *,
        resolver: WebhookDnsResolver | None = None,
        allowed_hosts: set[str] | None = None,
        blocked_hosts: set[str] | None = None,
        allowed_ports: set[int] | None = None,
        allow_private_networks: bool = False,
    ) -> None:
        self._resolver = (
            resolver
            or SystemWebhookDnsResolver()
        )

        self._allowed_hosts = {
            item.strip().lower()
            for item in (
                allowed_hosts
                or set()
            )
            if item.strip()
        }

        self._blocked_hosts = {
            item.strip().lower()
            for item in (
                blocked_hosts
                or {
                    "localhost",
                    "localhost.localdomain",
                    "metadata",
                    "metadata.google.internal",
                }
            )
            if item.strip()
        }

        self._allowed_ports = (
            allowed_ports
            or {
                443,
            }
        )

        self._allow_private_networks = (
            allow_private_networks
        )


    async def validate(
        self,
        endpoint_url: str,
    ) -> ResolvedWebhookDestination:
        """Validate one endpoint immediately before delivery."""

        try:
            parsed = urlsplit(
                endpoint_url
            )

        except ValueError as error:
            raise SettingsValidationError(
                field="endpoint_url",
                message=(
                    "Webhook endpoint URL is invalid."
                ),
                code="WEBHOOK_URL_INVALID",
            ) from error

        if parsed.scheme.lower() != "https":
            raise SettingsValidationError(
                field="endpoint_url",
                message=(
                    "Webhook endpoint must use HTTPS."
                ),
                code="WEBHOOK_HTTPS_REQUIRED",
            )

        if parsed.username is not None:
            raise SettingsValidationError(
                field="endpoint_url",
                message=(
                    "Webhook endpoint must not contain "
                    "embedded credentials."
                ),
                code=(
                    "WEBHOOK_EMBEDDED_CREDENTIALS"
                ),
            )

        if parsed.password is not None:
            raise SettingsValidationError(
                field="endpoint_url",
                message=(
                    "Webhook endpoint must not contain "
                    "embedded credentials."
                ),
                code=(
                    "WEBHOOK_EMBEDDED_CREDENTIALS"
                ),
            )

        host = parsed.hostname

        if host is None:
            raise SettingsValidationError(
                field="endpoint_url",
                message=(
                    "Webhook endpoint must contain a host."
                ),
                code="WEBHOOK_HOST_REQUIRED",
            )

        host = host.rstrip(
            "."
        ).lower()

        port = parsed.port or 443

        if port not in self._allowed_ports:
            raise SettingsValidationError(
                field="endpoint_url",
                message=(
                    "Webhook endpoint uses a port that is "
                    "not allowed."
                ),
                code="WEBHOOK_PORT_NOT_ALLOWED",
            )

        if host in self._blocked_hosts:
            raise SettingsValidationError(
                field="endpoint_url",
                message=(
                    "Webhook destination host is blocked."
                ),
                code="WEBHOOK_HOST_BLOCKED",
            )

        if (
            self._allowed_hosts
            and host not in self._allowed_hosts
        ):
            raise SettingsValidationError(
                field="endpoint_url",
                message=(
                    "Webhook destination host is not on "
                    "the deployment allowlist."
                ),
                code="WEBHOOK_HOST_NOT_ALLOWED",
            )

        addresses = await self._resolve_host(
            host=host,
            port=port,
        )

        for address in addresses:
            self._validate_address(
                address
            )

        return ResolvedWebhookDestination(
            url=endpoint_url,
            host=host,
            port=port,
            addresses=addresses,
        )


    async def _resolve_host(
        self,
        *,
        host: str,
        port: int,
    ) -> tuple[
        ipaddress.IPv4Address
        | ipaddress.IPv6Address,
        ...,
    ]:
        try:
            literal_address = (
                ipaddress.ip_address(
                    host
                )
            )

        except ValueError:
            return await self._resolver.resolve(
                host=host,
                port=port,
            )

        return (
            literal_address,
        )


    def _validate_address(
        self,
        address: (
            ipaddress.IPv4Address
            | ipaddress.IPv6Address
        ),
    ) -> None:
        if address.is_loopback:
            self._reject_address(
                "loopback"
            )

        if address.is_link_local:
            self._reject_address(
                "link-local"
            )

        if address.is_multicast:
            self._reject_address(
                "multicast"
            )

        if address.is_unspecified:
            self._reject_address(
                "unspecified"
            )

        if address.is_reserved:
            self._reject_address(
                "reserved"
            )

        if (
            address.is_private
            and not self._allow_private_networks
        ):
            self._reject_address(
                "private"
            )

        if not address.is_global:
            if (
                not self._allow_private_networks
                or not address.is_private
            ):
                self._reject_address(
                    "non-public"
                )


    @staticmethod
    def _reject_address(
        category: str,
    ) -> None:
        raise SettingsValidationError(
            field="endpoint_url",
            message=(
                "Webhook destination resolved to a "
                f"blocked {category} address."
            ),
            code="WEBHOOK_DESTINATION_BLOCKED",
        )


# ============================================================
# Serialization
# ============================================================


def serialize_webhook_payload(
    payload: dict[str, Any],
    *,
    maximum_bytes: int = (
        DEFAULT_MAX_REQUEST_BYTES
    ),
) -> bytes:
    """
    Serialize webhook JSON deterministically.

    The returned exact bytes must be used for both HMAC signing
    and HTTP transmission.
    """

    if maximum_bytes < 1:
        raise ValueError(
            "maximum_bytes must be positive."
        )

    try:
        body = json.dumps(
            payload,
            ensure_ascii=False,
            allow_nan=False,
            separators=(
                ",",
                ":",
            ),
            sort_keys=True,
        ).encode(
            "utf-8"
        )

    except (
        TypeError,
        ValueError,
    ) as error:
        raise SettingsValidationError(
            field="payload",
            message=(
                "Webhook payload is not valid JSON."
            ),
            code="WEBHOOK_PAYLOAD_INVALID",
        ) from error

    if len(body) > maximum_bytes:
        raise SettingsValidationError(
            field="payload",
            message=(
                "Webhook payload exceeds the configured "
                "size limit."
            ),
            code="WEBHOOK_PAYLOAD_TOO_LARGE",
        )

    return body


def hash_body(
    body: bytes,
) -> str:
    """Return non-secret SHA-256 body evidence."""

    return (
        "sha256:"
        + hashlib.sha256(
            body
        ).hexdigest()
    )


# ============================================================
# Retry Scheduling
# ============================================================


def calculate_retry_delay_seconds(
    *,
    attempt: int,
    initial_delay_seconds: int,
    maximum_delay_seconds: int,
    backoff_multiplier: float,
    jitter: bool,
    random_source: random.Random | None = None,
) -> float:
    """
    Calculate bounded exponential backoff.

    attempt=1 represents the initial delivery. The first retry
    after that attempt uses initial_delay_seconds.
    """

    if attempt < 1:
        raise ValueError(
            "attempt must be at least 1."
        )

    if initial_delay_seconds < 1:
        raise ValueError(
            "initial_delay_seconds must be positive."
        )

    if (
        maximum_delay_seconds
        < initial_delay_seconds
    ):
        raise ValueError(
            "maximum_delay_seconds must be at least "
            "initial_delay_seconds."
        )

    if backoff_multiplier < 1:
        raise ValueError(
            "backoff_multiplier must be at least 1."
        )

    exponential = (
        float(initial_delay_seconds)
        * (
            float(backoff_multiplier)
            ** max(
                attempt - 1,
                0,
            )
        )
    )

    bounded = min(
        exponential,
        float(
            maximum_delay_seconds
        ),
    )

    if not jitter:
        return bounded

    source = (
        random_source
        or random.SystemRandom()
    )

    return source.uniform(
        0.5 * bounded,
        bounded,
    )


def calculate_next_attempt_at(
    *,
    attempt: int,
    retry_policy: dict[str, Any],
    now: datetime | None = None,
) -> datetime | None:
    """
    Return the next retry time, or None when attempts are
    exhausted.
    """

    maximum_attempts = int(
        retry_policy.get(
            "maximum_attempts",
            5,
        )
    )

    if attempt >= maximum_attempts:
        return None

    delay = calculate_retry_delay_seconds(
        attempt=attempt,
        initial_delay_seconds=int(
            retry_policy.get(
                "initial_delay_seconds",
                5,
            )
        ),
        maximum_delay_seconds=int(
            retry_policy.get(
                "maximum_delay_seconds",
                300,
            )
        ),
        backoff_multiplier=float(
            retry_policy.get(
                "backoff_multiplier",
                2.0,
            )
        ),
        jitter=bool(
            retry_policy.get(
                "jitter",
                True,
            )
        ),
    )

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

    return current + timedelta(
        seconds=delay
    )


# ============================================================
# Delivery Worker
# ============================================================


class WebhookDeliveryWorker:
    """
    Deliver signed webhooks through a bounded HTTP client.

    Redirects are disabled. The endpoint is revalidated before
    every attempt.

    For production-grade anti-rebinding protection, deploy this
    worker behind a destination-filtering egress proxy.
    """

    def __init__(
        self,
        *,
        signing_secret_store:
            WebhookSigningSecretStore,
        destination_policy:
            WebhookDestinationPolicy | None = None,
        maximum_request_bytes: int = (
            DEFAULT_MAX_REQUEST_BYTES
        ),
        maximum_response_bytes: int = (
            DEFAULT_MAX_RESPONSE_BYTES
        ),
        connect_timeout_seconds: float = (
            DEFAULT_CONNECT_TIMEOUT_SECONDS
        ),
        read_timeout_seconds: float = (
            DEFAULT_READ_TIMEOUT_SECONDS
        ),
        write_timeout_seconds: float = (
            DEFAULT_WRITE_TIMEOUT_SECONDS
        ),
        pool_timeout_seconds: float = (
            DEFAULT_POOL_TIMEOUT_SECONDS
        ),
        user_agent: str = DEFAULT_USER_AGENT,
    ) -> None:
        if maximum_request_bytes < 1:
            raise ValueError(
                "maximum_request_bytes must be positive."
            )

        if maximum_response_bytes < 1:
            raise ValueError(
                "maximum_response_bytes must be positive."
            )

        self._signing_secret_store = (
            signing_secret_store
        )

        self._destination_policy = (
            destination_policy
            or WebhookDestinationPolicy()
        )

        self._maximum_request_bytes = (
            maximum_request_bytes
        )

        self._maximum_response_bytes = (
            maximum_response_bytes
        )

        self._timeout = httpx.Timeout(
            connect=connect_timeout_seconds,
            read=read_timeout_seconds,
            write=write_timeout_seconds,
            pool=pool_timeout_seconds,
        )

        self._user_agent = user_agent


    async def deliver(
        self,
        request: WebhookDeliveryRequest,
    ) -> WebhookDeliveryResult:
        """Execute one signed webhook delivery attempt."""

        self._validate_attempt(
            request
        )

        await self._destination_policy.validate(
            request.endpoint_url
        )

        body = serialize_webhook_payload(
            request.payload,
            maximum_bytes=(
                self._maximum_request_bytes
            ),
        )

        request_body_hash = hash_body(
            body
        )

        secret = (
            await self._signing_secret_store
            .resolve_for_signing(
                tenant_id=request.tenant_id,
                reference=(
                    request
                    .signing_secret_reference
                ),
            )
        )

        if not (
            WebhookSigningManager
            .verify_secret_identity(
                secret=secret,
                expected_hash=(
                    request
                    .signing_secret_hash
                ),
            )
        ):
            raise SettingsOperationNotAllowedError(
                operation="webhook.delivery.sign",
                reason=(
                    "Resolved signing material does not "
                    "match the expected credential."
                ),
            )

        signature = WebhookSigningManager.sign(
            body=body,
            secret=secret,
        )

        headers = self._build_headers(
            request=request,
            signature=signature,
        )

        started = time.monotonic()

        try:
            result = await self._send(
                endpoint_url=request.endpoint_url,
                body=body,
                headers=headers,
            )

        except httpx.TimeoutException:
            return self._failure_result(
                request=request,
                request_body_hash=(
                    request_body_hash
                ),
                started=started,
                error_code=(
                    "delivery_timeout"
                ),
                error_message=(
                    "Webhook delivery timed out."
                ),
            )

        except httpx.ConnectError:
            return self._failure_result(
                request=request,
                request_body_hash=(
                    request_body_hash
                ),
                started=started,
                error_code=(
                    "connection_failed"
                ),
                error_message=(
                    "Webhook destination connection failed."
                ),
            )

        except httpx.NetworkError:
            return self._failure_result(
                request=request,
                request_body_hash=(
                    request_body_hash
                ),
                started=started,
                error_code=(
                    "network_error"
                ),
                error_message=(
                    "Webhook delivery encountered a "
                    "network error."
                ),
            )

        except httpx.HTTPError:
            return self._failure_result(
                request=request,
                request_body_hash=(
                    request_body_hash
                ),
                started=started,
                error_code=(
                    "http_client_error"
                ),
                error_message=(
                    "Webhook delivery failed before a "
                    "valid response was received."
                ),
            )

        latency_ms = int(
            (
                time.monotonic()
                - started
            )
            * 1000
        )

        status_code = result.status_code

        successful = (
            200 <= status_code < 300
        )

        response_body_hash = (
            hash_body(
                result.body
            )
            if result.body is not None
            else None
        )

        if successful:
            return WebhookDeliveryResult(
                webhook_id=request.webhook_id,
                delivery_id=request.delivery_id,
                state="delivered",
                attempt=request.attempt,
                request_body_hash=(
                    request_body_hash
                ),
                signing_credential_id=(
                    request
                    .signing_credential_id
                ),
                response_status=(
                    status_code
                ),
                latency_ms=latency_ms,
                response_body_hash=(
                    response_body_hash
                ),
                response_body_bytes=(
                    len(result.body)
                    if result.body is not None
                    else 0
                ),
                next_attempt_at=None,
                delivered_at=datetime.now(
                    UTC
                ),
                error_code=None,
                error_message=None,
            )

        retryable = (
            status_code == 408
            or status_code == 425
            or status_code == 429
            or 500 <= status_code < 600
        )

        next_attempt_at = None

        if retryable:
            next_attempt_at = (
                calculate_next_attempt_at(
                    attempt=request.attempt,
                    retry_policy=(
                        request.retry_policy
                    ),
                )
            )

        state = (
            "retrying"
            if next_attempt_at is not None
            else "failed"
        )

        return WebhookDeliveryResult(
            webhook_id=request.webhook_id,
            delivery_id=request.delivery_id,
            state=state,
            attempt=request.attempt,
            request_body_hash=(
                request_body_hash
            ),
            signing_credential_id=(
                request.signing_credential_id
            ),
            response_status=status_code,
            latency_ms=latency_ms,
            response_body_hash=(
                response_body_hash
            ),
            response_body_bytes=(
                len(result.body)
                if result.body is not None
                else 0
            ),
            next_attempt_at=(
                next_attempt_at
            ),
            delivered_at=None,
            error_code=(
                f"http_status_{status_code}"
            ),
            error_message=(
                "Webhook destination returned an "
                "unsuccessful HTTP status."
            ),
        )


    # ========================================================
    # HTTP Transmission
    # ========================================================

    async def _send(
        self,
        *,
        endpoint_url: str,
        body: bytes,
        headers: dict[str, str],
    ) -> "_BoundedHttpResponse":
        """
        Send the exact signed bytes.

        Redirects are disabled to prevent destination-policy
        bypass through redirect chains.
        """

        async with httpx.AsyncClient(
            timeout=self._timeout,
            follow_redirects=False,
            verify=True,
            trust_env=False,
            max_redirects=MAX_REDIRECTS,
        ) as client:
            async with client.stream(
                "POST",
                endpoint_url,
                content=body,
                headers=headers,
            ) as response:
                response_body = (
                    await self._read_bounded_response(
                        response
                    )
                )

                return _BoundedHttpResponse(
                    status_code=(
                        response.status_code
                    ),
                    body=response_body,
                )


    async def _read_bounded_response(
        self,
        response: httpx.Response,
    ) -> bytes:
        """
        Read no more than maximum_response_bytes.

        Third-party response bodies are not returned to callers.
        Only their hash and byte count become evidence.
        """

        content_length = response.headers.get(
            "Content-Length"
        )

        if content_length is not None:
            try:
                declared_length = int(
                    content_length
                )

            except ValueError:
                declared_length = None

            if (
                declared_length is not None
                and declared_length
                > self._maximum_response_bytes
            ):
                raise httpx.HTTPError(
                    "Webhook response exceeded "
                    "the configured size limit."
                )

        chunks: list[bytes] = []
        total = 0

        async for chunk in response.aiter_bytes():
            total += len(
                chunk
            )

            if total > (
                self._maximum_response_bytes
            ):
                raise httpx.HTTPError(
                    "Webhook response exceeded "
                    "the configured size limit."
                )

            chunks.append(
                chunk
            )

        return b"".join(
            chunks
        )


    # ========================================================
    # Headers
    # ========================================================

    def _build_headers(
        self,
        *,
        request: WebhookDeliveryRequest,
        signature: WebhookSignature,
    ) -> dict[str, str]:
        headers = build_webhook_signature_headers(
            event_id=request.event_id,
            delivery_id=request.delivery_id,
            signature=signature,
        )

        headers.update(
            {
                "Accept":
                    "application/json",

                "Content-Type":
                    "application/json; charset=utf-8",

                "User-Agent":
                    self._user_agent,

                "X-OSHA-Event-Type":
                    request.event_type,

                "X-OSHA-Webhook-ID":
                    str(
                        request.webhook_id
                    ),
            }
        )

        if request.correlation_id:
            headers[
                "X-Correlation-ID"
            ] = request.correlation_id

        return headers


    # ========================================================
    # Failure Result
    # ========================================================

    @staticmethod
    def _failure_result(
        *,
        request: WebhookDeliveryRequest,
        request_body_hash: str,
        started: float,
        error_code: str,
        error_message: str,
    ) -> WebhookDeliveryResult:
        latency_ms = int(
            (
                time.monotonic()
                - started
            )
            * 1000
        )

        next_attempt_at = (
            calculate_next_attempt_at(
                attempt=request.attempt,
                retry_policy=(
                    request.retry_policy
                ),
            )
        )

        state = (
            "retrying"
            if next_attempt_at is not None
            else "failed"
        )

        return WebhookDeliveryResult(
            webhook_id=request.webhook_id,
            delivery_id=request.delivery_id,
            state=state,
            attempt=request.attempt,
            request_body_hash=(
                request_body_hash
            ),
            signing_credential_id=(
                request.signing_credential_id
            ),
            response_status=None,
            latency_ms=latency_ms,
            response_body_hash=None,
            response_body_bytes=None,
            next_attempt_at=(
                next_attempt_at
            ),
            delivered_at=None,
            error_code=error_code,
            error_message=error_message,
        )


    # ========================================================
    # Request Validation
    # ========================================================

    @staticmethod
    def _validate_attempt(
        request: WebhookDeliveryRequest,
    ) -> None:
        maximum_attempts = int(
            request.retry_policy.get(
                "maximum_attempts",
                5,
            )
        )

        if request.attempt < 1:
            raise SettingsValidationError(
                field="attempt",
                message=(
                    "Webhook delivery attempt must be "
                    "at least 1."
                ),
                code=(
                    "WEBHOOK_ATTEMPT_INVALID"
                ),
            )

        if request.attempt > maximum_attempts:
            raise SettingsOperationNotAllowedError(
                operation="webhook.delivery",
                reason=(
                    "Webhook delivery retry limit "
                    "has been exceeded."
                ),
            )


# ============================================================
# Internal HTTP Result
# ============================================================


@dataclass(frozen=True, slots=True)
class _BoundedHttpResponse:
    """Internal bounded HTTP response."""

    status_code: int

    body: bytes
