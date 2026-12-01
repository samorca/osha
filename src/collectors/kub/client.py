"""
Kubernetes API client and discovery layer.

Supported authentication:

- in-cluster ServiceAccount authentication
- kubeconfig current-context authentication
- explicit kubeconfig context selection
- bearer tokens
- client certificates
- kubeconfig exec credential plugins through the official Kubernetes client
- cloud-provider authentication supported by installed kubeconfig plugins

Supported API behavior:

- Kubernetes API discovery
- core and named API groups
- cluster-scoped and namespaced list operations
- pagination using metadata.continue
- resource-version provenance
- request timeouts
- bounded retries for transient errors
- RBAC-aware 401 and 403 handling
- API observation timing
- partial result preservation
- safe metadata filtering
- Secret-safe object sanitization

This module uses the official `kubernetes` Python package. Authentication,
TLS behavior, kubeconfig exec plugins, and HTTP pooling are delegated to that
library rather than reimplemented manually.

Security boundary:

The client never intentionally returns credential values through its safe
object helpers.

In particular, Kubernetes Secret objects are sanitized so that:

- `.data` values are removed
- `.stringData` values are removed
- service-account token values are removed
- Docker registry credential values are removed
- TLS private-key values are removed

Only Secret data-key names and counts are retained.

The client also filters annotation and label entries with credential-like
keys. Raw API operations are private implementation details and should not be
used directly by domain collectors.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import random
import re
import ssl
import time
from collections.abc import (
    Iterator,
    Mapping,
    Sequence,
)
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from types import MappingProxyType
from typing import Any
from urllib.parse import quote

from .schema import (
    KubernetesAPIObservation,
    KubernetesAccessOutcome,
    KubernetesCollectorIssue,
    KubernetesDomain,
    KubernetesGroupVersionResource,
    KubernetesIssueSeverity,
    KubernetesListMetadata,
    KubernetesObjectMetadata,
    KubernetesObjectReference,
    KubernetesResourceScope,
    bounded_text,
    immutable_mapping,
    parse_kubernetes_timestamp,
    string_mapping,
    utc_now,
)


# ---------------------------------------------------------------------------
# Optional Kubernetes client dependency
# ---------------------------------------------------------------------------

try:
    from kubernetes import client as kubernetes_client
    from kubernetes import config as kubernetes_config
    from kubernetes.client import ApiClient
    from kubernetes.client.exceptions import ApiException
    from kubernetes.config.config_exception import ConfigException

    KUBERNETES_CLIENT_AVAILABLE = True

except ImportError:
    kubernetes_client = None
    kubernetes_config = None
    ApiClient = Any

    class ApiException(Exception):
        """Fallback type when kubernetes is unavailable."""

        status: int | None = None
        reason: str | None = None
        body: str | None = None
        headers: Mapping[str, str] | None = None

    class ConfigException(Exception):
        """Fallback configuration exception."""

    KUBERNETES_CLIENT_AVAILABLE = False


# ---------------------------------------------------------------------------
# Paths and limits
# ---------------------------------------------------------------------------

DEFAULT_KUBECONFIG = Path.home() / ".kube" / "config"

SERVICE_ACCOUNT_DIRECTORY = Path(
    "/var/run/secrets/kubernetes.io/serviceaccount"
)

SERVICE_ACCOUNT_TOKEN = (
    SERVICE_ACCOUNT_DIRECTORY / "token"
)

SERVICE_ACCOUNT_NAMESPACE = (
    SERVICE_ACCOUNT_DIRECTORY / "namespace"
)

SERVICE_ACCOUNT_CA = (
    SERVICE_ACCOUNT_DIRECTORY / "ca.crt"
)

MAX_RESPONSE_BYTES = 256 * 1024 * 1024
MAX_PAGES = 100_000
MAX_ITEMS = 5_000_000
MAX_METADATA_ENTRIES = 10_000
MAX_METADATA_VALUE_LENGTH = 16 * 1024
MAX_ERROR_BODY_LENGTH = 64 * 1024
MAX_DATA_KEYS = 100_000
MAX_DISCOVERED_RESOURCES = 100_000

DEFAULT_PAGE_SIZE = 500
DEFAULT_REQUEST_TIMEOUT_SECONDS = 30.0
DEFAULT_CONNECT_TIMEOUT_SECONDS = 10.0
DEFAULT_RETRY_COUNT = 3
DEFAULT_RETRY_BACKOFF_SECONDS = 0.5
DEFAULT_RETRY_MAX_BACKOFF_SECONDS = 8.0


# ---------------------------------------------------------------------------
# Metadata filtering
# ---------------------------------------------------------------------------

_SENSITIVE_METADATA_KEY = re.compile(
    r"(?i)(?:"
    r"password|passwd|passphrase|pwd|secret|token|credential|"
    r"access[_-]?key|secret[_-]?key|private[_-]?key|"
    r"client[_-]?secret|authorization|auth[_-]?token|"
    r"api[_-]?key|session[_-]?key|connection[_-]?string|"
    r"registry[_-]?auth|docker[_-]?config|"
    r"certificate[_-]?key|tls[_-]?key|ssh[_-]?key"
    r")"
)

# These annotations are useful for topology and rollout correlation.
_SAFE_ANNOTATION_PREFIXES = (
    "app.kubernetes.io/",
    "deployment.kubernetes.io/",
    "statefulset.kubernetes.io/",
    "control-plane.alpha.kubernetes.io/",
    "kubernetes.io/",
    "node.alpha.kubernetes.io/",
    "storageclass.kubernetes.io/",
    "volume.kubernetes.io/",
    "pv.kubernetes.io/",
    "service.beta.kubernetes.io/",
    "cloud.google.com/",
    "eks.amazonaws.com/",
    "kubeadm.kubernetes.io/",
)

# These annotations can contain oversized or sensitive configuration blobs.
_BLOCKED_ANNOTATION_KEYS = frozenset(
    {
        "kubectl.kubernetes.io/last-applied-configuration",
        "kubernetes.io/change-cause",
        "openshift.io/token-secret.name",
        "openshift.io/token-secret.value",
        "control-plane.alpha.kubernetes.io/leader",
    }
)


# ---------------------------------------------------------------------------
# Configuration models
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesClientConfig:
    """Kubernetes connection and request configuration."""

    kubeconfig_path: str | None = None
    context: str | None = None

    prefer_in_cluster: bool = True

    server: str | None = None
    bearer_token: str | None = None

    client_certificate: str | None = None
    client_key: str | None = None
    certificate_authority: str | None = None

    verify_ssl: bool = True

    connect_timeout_seconds: float = (
        DEFAULT_CONNECT_TIMEOUT_SECONDS
    )
    request_timeout_seconds: float = (
        DEFAULT_REQUEST_TIMEOUT_SECONDS
    )

    page_size: int = DEFAULT_PAGE_SIZE
    max_pages: int = MAX_PAGES
    max_items: int = MAX_ITEMS

    retry_count: int = DEFAULT_RETRY_COUNT
    retry_backoff_seconds: float = (
        DEFAULT_RETRY_BACKOFF_SECONDS
    )
    retry_max_backoff_seconds: float = (
        DEFAULT_RETRY_MAX_BACKOFF_SECONDS
    )

    user_agent: str = (
        "collector-kubernetes/1.0"
    )

    include_managed_field_managers: bool = True

    def __post_init__(self) -> None:
        if self.connect_timeout_seconds <= 0:
            raise ValueError(
                "connect_timeout_seconds must be positive"
            )

        if self.request_timeout_seconds <= 0:
            raise ValueError(
                "request_timeout_seconds must be positive"
            )

        if not (
            1 <= self.page_size <= 10_000
        ):
            raise ValueError(
                "page_size must be between 1 and 10000"
            )

        if not (
            1 <= self.max_pages <= MAX_PAGES
        ):
            raise ValueError(
                "max_pages is outside the allowed range"
            )

        if not (
            1 <= self.max_items <= MAX_ITEMS
        ):
            raise ValueError(
                "max_items is outside the allowed range"
            )

        if not (
            0 <= self.retry_count <= 10
        ):
            raise ValueError(
                "retry_count must be between 0 and 10"
            )

        if self.retry_backoff_seconds < 0:
            raise ValueError(
                "retry_backoff_seconds must not be negative"
            )

        if self.retry_max_backoff_seconds < 0:
            raise ValueError(
                "retry_max_backoff_seconds must not be negative"
            )

        if (
            self.bearer_token
            and not self.server
        ):
            raise ValueError(
                "server is required with an explicit bearer token"
            )

        if bool(
            self.client_certificate
        ) != bool(
            self.client_key
        ):
            raise ValueError(
                "client_certificate and client_key must be supplied together"
            )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesConnectionInfo:
    """Safe connection provenance without credentials."""

    server: str | None

    context: str | None = None
    kubeconfig_path: str | None = None

    in_cluster: bool = False

    verify_ssl: bool = True
    certificate_authority: str | None = None

    authentication_type: str = "unknown"

    client_version: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "attributes",
            immutable_mapping(
                self.attributes
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesPage:
    """One Kubernetes list page."""

    items: tuple[
        Mapping[str, Any],
        ...
    ]

    metadata: KubernetesListMetadata

    observation: KubernetesAPIObservation

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "items",
            tuple(
                MappingProxyType(
                    dict(item)
                )
                for item in self.items
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesListResult:
    """Complete paginated Kubernetes list result."""

    gvr: KubernetesGroupVersionResource

    namespace: str | None = None

    items: tuple[
        Mapping[str, Any],
        ...
    ] = ()

    metadata: KubernetesListMetadata = field(
        default_factory=KubernetesListMetadata
    )

    observations: tuple[
        KubernetesAPIObservation,
        ...
    ] = ()

    issues: tuple[
        KubernetesCollectorIssue,
        ...
    ] = ()

    complete: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "items",
            tuple(
                MappingProxyType(
                    dict(item)
                )
                for item in self.items
            ),
        )

        object.__setattr__(
            self,
            "observations",
            tuple(
                self.observations
            ),
        )

        object.__setattr__(
            self,
            "issues",
            tuple(
                self.issues
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesDiscoveryResult:
    """Kubernetes API discovery result."""

    resources: tuple[
        KubernetesGroupVersionResource,
        ...
    ] = ()

    preferred_versions: Mapping[
        str,
        str,
    ] = field(
        default_factory=lambda: MappingProxyType({})
    )

    observations: tuple[
        KubernetesAPIObservation,
        ...
    ] = ()

    issues: tuple[
        KubernetesCollectorIssue,
        ...
    ] = ()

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
            "preferred_versions",
            MappingProxyType(
                dict(
                    self.preferred_versions
                )
            ),
        )

        object.__setattr__(
            self,
            "observations",
            tuple(
                self.observations
            ),
        )

        object.__setattr__(
            self,
            "issues",
            tuple(
                self.issues
            ),
        )

    def find(
        self,
        *,
        group: str,
        version: str,
        resource: str,
    ) -> KubernetesGroupVersionResource | None:
        """Find one exact discovered GVR."""

        return next(
            (
                value
                for value in self.resources
                if (
                    value.group == group
                    and value.version == version
                    and value.resource == resource
                )
            ),
            None,
        )

    def preferred(
        self,
        *,
        group: str,
        resource: str,
    ) -> KubernetesGroupVersionResource | None:
        """Find a preferred GVR for a group/resource."""

        preferred_version = (
            self.preferred_versions.get(
                group
            )
        )

        candidates = [
            value
            for value in self.resources
            if (
                value.group == group
                and value.resource == resource
            )
        ]

        if preferred_version:
            selected = next(
                (
                    value
                    for value in candidates
                    if value.version == preferred_version
                ),
                None,
            )

            if selected is not None:
                return selected

        return next(
            (
                value
                for value in candidates
                if value.preferred
            ),
            candidates[0]
            if candidates
            else None,
        )


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class KubernetesClientError(RuntimeError):
    """Base client error."""


class KubernetesDependencyError(
    KubernetesClientError
):
    """The official Kubernetes client is unavailable."""


class KubernetesAuthenticationError(
    KubernetesClientError
):
    """Kubernetes authentication could not be configured."""


class KubernetesResponseLimitError(
    KubernetesClientError
):
    """A configured response limit was reached."""


# ---------------------------------------------------------------------------
# Safe object helpers
# ---------------------------------------------------------------------------

def filter_metadata(
    value: Mapping[Any, Any] | None,
    *,
    annotations: bool = False,
) -> Mapping[str, str]:
    """
    Filter Kubernetes labels or annotations.

    Credential-like keys are removed. Oversized values are bounded. The
    last-applied configuration annotation is omitted because it can contain a
    full embedded object, including Secret-like configuration.
    """

    if not value:
        return MappingProxyType({})

    output: dict[str, str] = {}

    for raw_key, raw_value in list(
        value.items()
    )[
        :MAX_METADATA_ENTRIES
    ]:
        key = str(raw_key).strip()

        if not key:
            continue

        lowered = key.lower()

        if (
            _SENSITIVE_METADATA_KEY.search(
                key
            )
            or lowered
            in _BLOCKED_ANNOTATION_KEYS
        ):
            continue

        if (
            annotations
            and len(key) > 512
        ):
            continue

        selected = bounded_text(
            raw_value,
            maximum_length=(
                MAX_METADATA_VALUE_LENGTH
            ),
        )

        if selected is None:
            continue

        output[key] = selected

    return MappingProxyType(output)


def sanitize_owner_reference(
    value: Mapping[str, Any],
) -> KubernetesObjectReference | None:
    """Convert one ownerReference safely."""

    api_version = bounded_text(
        value.get("apiVersion")
    )

    kind = bounded_text(
        value.get("kind")
    )

    name = bounded_text(
        value.get("name")
    )

    if (
        api_version is None
        or kind is None
        or name is None
    ):
        return None

    return KubernetesObjectReference(
        api_version=api_version,
        kind=kind,
        name=name,
        uid=bounded_text(
            value.get("uid")
        ),
        controller=(
            value.get("controller")
            if isinstance(
                value.get("controller"),
                bool,
            )
            else None
        ),
        block_owner_deletion=(
            value.get(
                "blockOwnerDeletion"
            )
            if isinstance(
                value.get(
                    "blockOwnerDeletion"
                ),
                bool,
            )
            else None
        ),
    )


def object_metadata(
    value: Mapping[str, Any],
    *,
    include_managed_field_managers: bool = True,
) -> KubernetesObjectMetadata | None:
    """Extract safe ObjectMeta from an API object."""

    metadata = value.get(
        "metadata"
    )

    if not isinstance(
        metadata,
        Mapping,
    ):
        return None

    name = bounded_text(
        metadata.get("name")
    )

    if name is None:
        return None

    owner_references: list[
        KubernetesObjectReference
    ] = []

    for item in metadata.get(
        "ownerReferences",
        (),
    ) or ():
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        selected = (
            sanitize_owner_reference(
                item
            )
        )

        if selected is not None:
            owner_references.append(
                selected
            )

    managers: set[str] = set()

    if include_managed_field_managers:
        for item in metadata.get(
            "managedFields",
            (),
        ) or ():
            if not isinstance(
                item,
                Mapping,
            ):
                continue

            manager = bounded_text(
                item.get("manager")
            )

            if manager:
                managers.add(manager)

    generation = metadata.get(
        "generation"
    )

    deletion_grace = metadata.get(
        "deletionGracePeriodSeconds"
    )

    return KubernetesObjectMetadata(
        name=name,
        namespace=bounded_text(
            metadata.get("namespace")
        ),
        uid=bounded_text(
            metadata.get("uid")
        ),
        resource_version=bounded_text(
            metadata.get(
                "resourceVersion"
            )
        ),
        generation=(
            int(generation)
            if isinstance(
                generation,
                int,
            )
            else None
        ),
        creation_timestamp=(
            parse_kubernetes_timestamp(
                metadata.get(
                    "creationTimestamp"
                )
            )
        ),
        deletion_timestamp=(
            parse_kubernetes_timestamp(
                metadata.get(
                    "deletionTimestamp"
                )
            )
        ),
        deletion_grace_period_seconds=(
            int(deletion_grace)
            if isinstance(
                deletion_grace,
                int,
            )
            else None
        ),
        labels=filter_metadata(
            metadata.get("labels")
            if isinstance(
                metadata.get("labels"),
                Mapping,
            )
            else None,
        ),
        annotations=filter_metadata(
            metadata.get(
                "annotations"
            )
            if isinstance(
                metadata.get(
                    "annotations"
                ),
                Mapping,
            )
            else None,
            annotations=True,
        ),
        finalizers=tuple(
            str(item)
            for item in metadata.get(
                "finalizers",
                (),
            ) or ()
            if item is not None
        ),
        owner_references=tuple(
            owner_references
        ),
        managed_fields_managers=tuple(
            sorted(managers)
        ),
    )


def sanitize_secret(
    value: Mapping[str, Any],
) -> Mapping[str, Any]:
    """
    Produce a Secret-safe inventory object.

    Secret payload values are never copied.
    """

    metadata = value.get(
        "metadata"
    )

    selected_metadata: dict[
        str,
        Any
    ] = {}

    if isinstance(
        metadata,
        Mapping,
    ):
        selected_metadata = {
            "name": metadata.get("name"),
            "namespace": metadata.get(
                "namespace"
            ),
            "uid": metadata.get("uid"),
            "resourceVersion": (
                metadata.get(
                    "resourceVersion"
                )
            ),
            "generation": (
                metadata.get(
                    "generation"
                )
            ),
            "creationTimestamp": (
                metadata.get(
                    "creationTimestamp"
                )
            ),
            "deletionTimestamp": (
                metadata.get(
                    "deletionTimestamp"
                )
            ),
            "labels": dict(
                filter_metadata(
                    metadata.get("labels")
                    if isinstance(
                        metadata.get(
                            "labels"
                        ),
                        Mapping,
                    )
                    else None
                )
            ),
            "annotations": dict(
                filter_metadata(
                    metadata.get(
                        "annotations"
                    )
                    if isinstance(
                        metadata.get(
                            "annotations"
                        ),
                        Mapping,
                    )
                    else None,
                    annotations=True,
                )
            ),
            "finalizers": tuple(
                str(item)
                for item in metadata.get(
                    "finalizers",
                    (),
                ) or ()
                if item is not None
            ),
            "ownerReferences": tuple(
                dict(item)
                for item in metadata.get(
                    "ownerReferences",
                    (),
                ) or ()
                if isinstance(
                    item,
                    Mapping,
                )
            ),
        }

    data = value.get("data")

    data_keys = (
        tuple(
            sorted(
                str(key)
                for key in data.keys()
            )
        )[
            :MAX_DATA_KEYS
        ]
        if isinstance(
            data,
            Mapping,
        )
        else ()
    )

    string_data = value.get(
        "stringData"
    )

    string_data_keys = (
        tuple(
            sorted(
                str(key)
                for key
                in string_data.keys()
            )
        )[
            :MAX_DATA_KEYS
        ]
        if isinstance(
            string_data,
            Mapping,
        )
        else ()
    )

    all_keys = tuple(
        sorted(
            set(
                data_keys
            )
            | set(
                string_data_keys
            )
        )
    )[
        :MAX_DATA_KEYS
    ]

    return MappingProxyType(
        {
            "apiVersion": (
                value.get(
                    "apiVersion",
                    "v1",
                )
            ),
            "kind": (
                value.get(
                    "kind",
                    "Secret",
                )
            ),
            "metadata": (
                selected_metadata
            ),
            "type": value.get("type"),
            "immutable": (
                value.get("immutable")
            ),
            "dataKeys": all_keys,
            "dataKeyCount": len(
                all_keys
            ),
        }
    )


def sanitize_config_map(
    value: Mapping[str, Any],
) -> Mapping[str, Any]:
    """
    Produce ConfigMap inventory without copying values.

    ConfigMaps are not guaranteed to be non-sensitive, so only key names and
    counts are retained by the generic client.
    """

    metadata = value.get(
        "metadata"
    )

    selected_metadata: dict[
        str,
        Any
    ] = {}

    if isinstance(
        metadata,
        Mapping,
    ):
        selected_metadata = {
            "name": metadata.get("name"),
            "namespace": metadata.get(
                "namespace"
            ),
            "uid": metadata.get("uid"),
            "resourceVersion": (
                metadata.get(
                    "resourceVersion"
                )
            ),
            "generation": (
                metadata.get(
                    "generation"
                )
            ),
            "creationTimestamp": (
                metadata.get(
                    "creationTimestamp"
                )
            ),
            "deletionTimestamp": (
                metadata.get(
                    "deletionTimestamp"
                )
            ),
            "labels": dict(
                filter_metadata(
                    metadata.get("labels")
                    if isinstance(
                        metadata.get(
                            "labels"
                        ),
                        Mapping,
                    )
                    else None
                )
            ),
            "annotations": dict(
                filter_metadata(
                    metadata.get(
                        "annotations"
                    )
                    if isinstance(
                        metadata.get(
                            "annotations"
                        ),
                        Mapping,
                    )
                    else None,
                    annotations=True,
                )
            ),
        }

    data = value.get("data")

    binary_data = value.get(
        "binaryData"
    )

    data_keys = (
        set(
            str(key)
            for key in data.keys()
        )
        if isinstance(
            data,
            Mapping,
        )
        else set()
    )

    binary_keys = (
        set(
            str(key)
            for key
            in binary_data.keys()
        )
        if isinstance(
            binary_data,
            Mapping,
        )
        else set()
    )

    all_keys = tuple(
        sorted(
            data_keys
            | binary_keys
        )
    )[
        :MAX_DATA_KEYS
    ]

    return MappingProxyType(
        {
            "apiVersion": (
                value.get(
                    "apiVersion",
                    "v1",
                )
            ),
            "kind": (
                value.get(
                    "kind",
                    "ConfigMap",
                )
            ),
            "metadata": (
                selected_metadata
            ),
            "immutable": (
                value.get("immutable")
            ),
            "dataKeys": all_keys,
            "dataKeyCount": len(
                all_keys
            ),
        }
    )


def sanitize_api_object(
    value: Mapping[str, Any],
) -> Mapping[str, Any]:
    """
    Sanitize an object returned to domain collectors.

    Secret and ConfigMap contents are stripped. Other objects remain
    structurally available because workload, RBAC, network, and storage
    collectors need their specifications.
    """

    kind = str(
        value.get(
            "kind",
            ""
        )
    )

    if kind == "Secret":
        return sanitize_secret(value)

    if kind == "ConfigMap":
        return sanitize_config_map(
            value
        )

    selected = dict(value)

    metadata = selected.get(
        "metadata"
    )

    if isinstance(
        metadata,
        Mapping,
    ):
        safe_metadata = dict(
            metadata
        )

        safe_metadata.pop(
            "managedFields",
            None,
        )

        safe_metadata["labels"] = dict(
            filter_metadata(
                metadata.get("labels")
                if isinstance(
                    metadata.get("labels"),
                    Mapping,
                )
                else None
            )
        )

        safe_metadata[
            "annotations"
        ] = dict(
            filter_metadata(
                metadata.get(
                    "annotations"
                )
                if isinstance(
                    metadata.get(
                        "annotations"
                    ),
                    Mapping,
                )
                else None,
                annotations=True,
            )
        )

        selected[
            "metadata"
        ] = safe_metadata

    return MappingProxyType(
        selected
    )


# ---------------------------------------------------------------------------
# API error handling
# ---------------------------------------------------------------------------

def access_outcome_from_status(
    status: int | None,
) -> KubernetesAccessOutcome:
    """Map HTTP status code to access outcome."""

    if status is None:
        return KubernetesAccessOutcome.ERROR

    if 200 <= status < 300:
        return KubernetesAccessOutcome.ALLOWED

    if status == 401:
        return KubernetesAccessOutcome.UNAUTHORIZED

    if status == 403:
        return KubernetesAccessOutcome.FORBIDDEN

    if status == 404:
        return KubernetesAccessOutcome.NOT_FOUND

    if status in {
        408,
        409,
        429,
        500,
        502,
        503,
        504,
    }:
        return KubernetesAccessOutcome.UNAVAILABLE

    return KubernetesAccessOutcome.ERROR


def _retryable_status(
    status: int | None,
) -> bool:
    """Return whether an API response is transient."""

    return status in {
        408,
        409,
        429,
        500,
        502,
        503,
        504,
    }


def _api_exception_body(
    error: ApiException,
) -> str | None:
    """Return bounded, non-credential API error detail."""

    value = getattr(
        error,
        "body",
        None,
    ) or getattr(
        error,
        "reason",
        None,
    )

    if value is None:
        return None

    text = str(value).strip()

    if not text:
        return None

    # Kubernetes Status responses do not normally contain credentials, but
    # keep the retained error body bounded.
    return text[
        :MAX_ERROR_BODY_LENGTH
    ]


def _issue_for_api_error(
    *,
    domain: KubernetesDomain,
    operation: str,
    gvr: KubernetesGroupVersionResource,
    namespace: str | None,
    error: ApiException,
    observed_at: datetime,
) -> KubernetesCollectorIssue:
    """Convert an API exception to a collector issue."""

    status = getattr(
        error,
        "status",
        None,
    )

    outcome = (
        access_outcome_from_status(
            status
        )
    )

    severity = {
        KubernetesAccessOutcome.FORBIDDEN:
            KubernetesIssueSeverity.INFO,
        KubernetesAccessOutcome.UNAUTHORIZED:
            KubernetesIssueSeverity.ERROR,
        KubernetesAccessOutcome.NOT_FOUND:
            KubernetesIssueSeverity.INFO,
        KubernetesAccessOutcome.UNAVAILABLE:
            KubernetesIssueSeverity.WARNING,
    }.get(
        outcome,
        KubernetesIssueSeverity.WARNING,
    )

    return KubernetesCollectorIssue(
        domain=domain,
        code=(
            operation
            + "_"
            + gvr.resource
            + "_"
            + outcome.value
        ),
        message=(
            f"Kubernetes API operation "
            f"{operation!r} for "
            f"{gvr.identity!r} returned "
            f"{status or 'an error'}."
        ),
        severity=severity,
        observed_at=observed_at,
        api_group=gvr.group,
        api_version=gvr.version,
        api_resource=gvr.resource,
        namespace=namespace,
        access_outcome=outcome,
        retryable=(
            _retryable_status(
                status
            )
        ),
        attributes={
            "status": status,
            "reason": bounded_text(
                getattr(
                    error,
                    "reason",
                    None,
                ),
                maximum_length=4096,
            ),
            "body": (
                _api_exception_body(
                    error
                )
            ),
        },
    )


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------

class KubernetesAPIClient:
    """RBAC-aware Kubernetes API and discovery client."""

    def __init__(
        self,
        *,
        config: KubernetesClientConfig | None = None,
    ) -> None:
        self.config = (
            config
            or KubernetesClientConfig()
        )

        self._api_client: ApiClient | None = None
        self._connection_info: (
            KubernetesConnectionInfo
            | None
        ) = None

    @property
    def connection_info(
        self,
    ) -> KubernetesConnectionInfo:
        """Return safe connection provenance."""

        if self._connection_info is None:
            self.connect()

        assert self._connection_info is not None

        return self._connection_info

    @property
    def api_client(
        self,
    ) -> ApiClient:
        """Return connected official API client."""

        if self._api_client is None:
            self.connect()

        assert self._api_client is not None

        return self._api_client

    def connect(
        self,
    ) -> KubernetesConnectionInfo:
        """Configure and return the Kubernetes API client."""

        if not KUBERNETES_CLIENT_AVAILABLE:
            raise KubernetesDependencyError(
                "The `kubernetes` Python package is required. "
                "Install it with `pip install kubernetes`."
            )

        configuration = (
            kubernetes_client.Configuration()
        )

        in_cluster = False
        authentication_type = "unknown"
        selected_context: str | None = None
        selected_kubeconfig: (
            str
            | None
        ) = None

        if self.config.server:
            self._configure_explicit(
                configuration
            )

            authentication_type = (
                "bearer_token"
                if self.config.bearer_token
                else "client_certificate"
                if self.config.client_certificate
                else "anonymous"
            )

        else:
            configured = False

            if (
                self.config.prefer_in_cluster
                and self._in_cluster_available()
            ):
                try:
                    kubernetes_config.load_incluster_config(
                        client_configuration=configuration
                    )

                    configured = True
                    in_cluster = True
                    authentication_type = (
                        "service_account"
                    )

                except ConfigException:
                    configured = False

            if not configured:
                kubeconfig_path = (
                    self.config.kubeconfig_path
                    or os.environ.get(
                        "KUBECONFIG"
                    )
                    or str(
                        DEFAULT_KUBECONFIG
                    )
                )

                try:
                    kubernetes_config.load_kube_config(
                        config_file=(
                            kubeconfig_path
                        ),
                        context=(
                            self.config.context
                        ),
                        client_configuration=(
                            configuration
                        ),
                        persist_config=False,
                    )

                except ConfigException as error:
                    raise KubernetesAuthenticationError(
                        "Kubernetes kubeconfig could not be loaded."
                    ) from error

                selected_context = (
                    self.config.context
                )

                selected_kubeconfig = (
                    kubeconfig_path
                )

                authentication_type = (
                    "kubeconfig"
                )

        configuration.verify_ssl = (
            self.config.verify_ssl
            and configuration.verify_ssl
        )

        configuration.user_agent = (
            self.config.user_agent
        )

        self._api_client = (
            kubernetes_client.ApiClient(
                configuration=configuration
            )
        )

        self._connection_info = (
            KubernetesConnectionInfo(
                server=bounded_text(
                    configuration.host
                ),
                context=selected_context,
                kubeconfig_path=(
                    selected_kubeconfig
                ),
                in_cluster=in_cluster,
                verify_ssl=(
                    configuration.verify_ssl
                ),
                certificate_authority=(
                    bounded_text(
                        configuration.ssl_ca_cert
                    )
                ),
                authentication_type=(
                    authentication_type
                ),
                client_version=(
                    getattr(
                        kubernetes_client,
                        "__version__",
                        None,
                    )
                ),
                attributes={
                    "proxy_configured": bool(
                        getattr(
                            configuration,
                            "proxy",
                            None,
                        )
                    ),
                    "client_certificate_configured": bool(
                        getattr(
                            configuration,
                            "cert_file",
                            None,
                        )
                    ),
                },
            )
        )

        return self._connection_info

    def _configure_explicit(
        self,
        configuration: Any,
    ) -> None:
        """Configure an explicit API server."""

        configuration.host = (
            self.config.server
        )

        configuration.verify_ssl = (
            self.config.verify_ssl
        )

        if self.config.bearer_token:
            configuration.api_key[
                "authorization"
            ] = (
                self.config.bearer_token
            )

            configuration.api_key_prefix[
                "authorization"
            ] = "Bearer"

        if self.config.client_certificate:
            configuration.cert_file = (
                self.config.client_certificate
            )

            configuration.key_file = (
                self.config.client_key
            )

        if self.config.certificate_authority:
            configuration.ssl_ca_cert = (
                self.config.certificate_authority
            )

    @staticmethod
    def _in_cluster_available() -> bool:
        """Return whether in-cluster credentials are present."""

        return (
            bool(
                os.environ.get(
                    "KUBERNETES_SERVICE_HOST"
                )
            )
            and SERVICE_ACCOUNT_TOKEN.is_file()
        )

    def close(
        self,
    ) -> None:
        """Close the underlying HTTP pool."""

        if self._api_client is not None:
            try:
                self._api_client.close()
            except Exception:
                pass

        self._api_client = None

    def __enter__(
        self,
    ) -> KubernetesAPIClient:
        self.connect()
        return self

    def __exit__(
        self,
        _exception_type: Any,
        _exception: Any,
        _traceback: Any,
    ) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Paths
    # ------------------------------------------------------------------

    @staticmethod
    def gvr_path(
        gvr: KubernetesGroupVersionResource,
        *,
        namespace: str | None = None,
        name: str | None = None,
    ) -> str:
        """Build a Kubernetes REST path for a GVR."""

        if gvr.group:
            root = (
                "/apis/"
                + quote(
                    gvr.group,
                    safe="",
                )
                + "/"
                + quote(
                    gvr.version,
                    safe="",
                )
            )
        else:
            root = (
                "/api/"
                + quote(
                    gvr.version,
                    safe="",
                )
            )

        if namespace is not None:
            root += (
                "/namespaces/"
                + quote(
                    namespace,
                    safe="",
                )
            )

        root += (
            "/"
            + quote(
                gvr.resource,
                safe=""
            )
        )

        if name is not None:
            root += (
                "/"
                + quote(
                    name,
                    safe="",
                )
            )

        return root

    # ------------------------------------------------------------------
    # Requests
    # ------------------------------------------------------------------

    def _request(
        self,
        *,
        path: str,
        method: str = "GET",
        query_params: Sequence[
            tuple[str, Any]
        ] = (),
        headers: Mapping[
            str,
            str
        ] | None = None,
    ) -> tuple[
        Mapping[str, Any],
        int,
        Mapping[str, str],
    ]:
        """Perform one bounded JSON API request with retries."""

        last_error: (
            ApiException
            | None
        ) = None

        for attempt in range(
            self.config.retry_count
            + 1
        ):
            try:
                response = (
                    self.api_client.call_api(
                        path,
                        method,
                        path_params={},
                        query_params=list(
                            query_params
                        ),
                        header_params={
                            "Accept": (
                                "application/json"
                            ),
                            **dict(
                                headers
                                or {}
                            ),
                        },
                        body=None,
                        post_params=[],
                        files={},
                        response_type=None,
                        auth_settings=[
                            "BearerToken",
                        ],
                        async_req=False,
                        _return_http_data_only=False,
                        _preload_content=False,
                        _request_timeout=(
                            self.config.connect_timeout_seconds,
                            self.config.request_timeout_seconds,
                        ),
                        collection_formats={},
                        _request_auth=None,
                    )
                )

                data = getattr(
                    response,
                    "data",
                    None,
                )

                status = int(
                    getattr(
                        response,
                        "status",
                        200,
                    )
                )

                response_headers = dict(
                    getattr(
                        response,
                        "headers",
                        {},
                    )
                    or {}
                )

                if data is None:
                    return (
                        MappingProxyType({}),
                        status,
                        MappingProxyType(
                            response_headers
                        ),
                    )

                if isinstance(
                    data,
                    bytes,
                ):
                    if (
                        len(data)
                        > MAX_RESPONSE_BYTES
                    ):
                        raise KubernetesResponseLimitError(
                            "Kubernetes API response exceeded the byte limit."
                        )

                    text = data.decode(
                        "utf-8",
                        errors="replace",
                    )

                else:
                    text = str(data)

                    if (
                        len(
                            text.encode(
                                "utf-8",
                                errors="replace",
                            )
                        )
                        > MAX_RESPONSE_BYTES
                    ):
                        raise KubernetesResponseLimitError(
                            "Kubernetes API response exceeded the byte limit."
                        )

                value = json.loads(
                    text
                ) if text else {}

                if not isinstance(
                    value,
                    Mapping,
                ):
                    raise KubernetesClientError(
                        "Kubernetes API response was not a JSON object."
                    )

                return (
                    MappingProxyType(
                        dict(value)
                    ),
                    status,
                    MappingProxyType(
                        response_headers
                    ),
                )

            except ApiException as error:
                last_error = error

                status = getattr(
                    error,
                    "status",
                    None,
                )

                if (
                    attempt
                    >= self.config.retry_count
                    or not _retryable_status(
                        status
                    )
                ):
                    raise

                retry_after = self._retry_after_seconds(
                    error
                )

                if retry_after is None:
                    retry_after = min(
                        self.config.retry_max_backoff_seconds,
                        (
                            self.config.retry_backoff_seconds
                            * (
                                2
                                ** attempt
                            )
                        ),
                    )

                    retry_after *= (
                        0.75
                        + random.random()
                        * 0.5
                    )

                if retry_after > 0:
                    time.sleep(
                        retry_after
                    )

        if last_error is not None:
            raise last_error

        raise KubernetesClientError(
            "Kubernetes request failed without an API exception."
        )

    @staticmethod
    def _retry_after_seconds(
        error: ApiException,
    ) -> float | None:
        """Read Retry-After from an API error."""

        headers = getattr(
            error,
            "headers",
            None,
        )

        if not isinstance(
            headers,
            Mapping,
        ):
            return None

        value = headers.get(
            "Retry-After"
        ) or headers.get(
            "retry-after"
        )

        if value is None:
            return None

        try:
            return max(
                0.0,
                float(value),
            )
        except ValueError:
            return None

    def get_path(
        self,
        path: str,
        *,
        query_params: Sequence[
            tuple[str, Any]
        ] = (),
    ) -> Mapping[str, Any]:
        """GET a safe Kubernetes API path."""

        value, _, _ = self._request(
            path=path,
            method="GET",
            query_params=query_params,
        )

        return value

    def get_resource(
        self,
        gvr: KubernetesGroupVersionResource,
        *,
        name: str,
        namespace: str | None = None,
    ) -> Mapping[str, Any]:
        """Get and sanitize one Kubernetes object."""

        if (
            gvr.namespaced is True
            and namespace is None
        ):
            raise ValueError(
                "namespace is required for a namespaced get"
            )

        value = self.get_path(
            self.gvr_path(
                gvr,
                namespace=namespace,
                name=name,
            )
        )

        return sanitize_api_object(
            value
        )

    # ------------------------------------------------------------------
    # Pagination
    # ------------------------------------------------------------------

    def list_pages(
        self,
        gvr: KubernetesGroupVersionResource,
        *,
        namespace: str | None = None,
        label_selector: str | None = None,
        field_selector: str | None = None,
        resource_version: str | None = None,
        domain: KubernetesDomain = KubernetesDomain.API,
    ) -> Iterator[KubernetesPage]:
        """Yield sanitized Kubernetes list pages."""

        if (
            gvr.namespaced is True
            and namespace is None
        ):
            # Listing a namespaced resource without a namespace is a legal
            # all-namespaces operation. Do not reject it.
            pass

        continue_token: str | None = None

        item_count = 0

        for page_number in range(
            1,
            self.config.max_pages
            + 1,
        ):
            query: list[
                tuple[
                    str,
                    Any,
                ]
            ] = [
                (
                    "limit",
                    self.config.page_size,
                ),
            ]

            if continue_token:
                query.append(
                    (
                        "continue",
                        continue_token,
                    )
                )

            if label_selector:
                query.append(
                    (
                        "labelSelector",
                        label_selector,
                    )
                )

            if field_selector:
                query.append(
                    (
                        "fieldSelector",
                        field_selector,
                    )
                )

            if resource_version:
                query.append(
                    (
                        "resourceVersion",
                        resource_version,
                    )
                )

            started_at = utc_now()
            monotonic_start = (
                time.monotonic()
            )

            path = self.gvr_path(
                gvr,
                namespace=namespace,
            )

            value, status, _headers = (
                self._request(
                    path=path,
                    method="GET",
                    query_params=query,
                )
            )

            finished_at = utc_now()

            raw_items = value.get(
                "items",
                (),
            )

            if not isinstance(
                raw_items,
                list,
            ):
                raw_items = []

            remaining_capacity = (
                self.config.max_items
                - item_count
            )

            selected_items = (
                raw_items[
                    :remaining_capacity
                ]
            )

            sanitized = tuple(
                sanitize_api_object(
                    item
                )
                for item
                in selected_items
                if isinstance(
                    item,
                    Mapping,
                )
            )

            item_count += len(
                sanitized
            )

            metadata = value.get(
                "metadata",
                {},
            )

            if not isinstance(
                metadata,
                Mapping,
            ):
                metadata = {}

            continue_token = bounded_text(
                metadata.get(
                    "continue"
                )
            )

            list_metadata = (
                KubernetesListMetadata(
                    resource_version=(
                        bounded_text(
                            metadata.get(
                                "resourceVersion"
                            )
                        )
                    ),
                    continue_token=(
                        continue_token
                    ),
                    remaining_item_count=(
                        int(
                            metadata[
                                "remainingItemCount"
                            ]
                        )
                        if isinstance(
                            metadata.get(
                                "remainingItemCount"
                            ),
                            int,
                        )
                        else None
                    ),
                    item_count=len(
                        sanitized
                    ),
                    page_count=page_number,
                )
            )

            observation = (
                KubernetesAPIObservation(
                    operation="list",
                    gvr=gvr,
                    namespace=namespace,
                    started_at=started_at,
                    finished_at=(
                        finished_at
                    ),
                    duration_seconds=(
                        time.monotonic()
                        - monotonic_start
                    ),
                    outcome=(
                        KubernetesAccessOutcome.ALLOWED
                    ),
                    status_code=status,
                    list_metadata=(
                        list_metadata
                    ),
                    attributes={
                        "page": page_number,
                        "path": path,
                    },
                )
            )

            yield KubernetesPage(
                items=sanitized,
                metadata=list_metadata,
                observation=observation,
            )

            if (
                item_count
                >= self.config.max_items
            ):
                raise KubernetesResponseLimitError(
                    "Kubernetes list item limit was reached."
                )

            if not continue_token:
                return

        raise KubernetesResponseLimitError(
            "Kubernetes list page limit was reached."
        )

    def list_resources(
        self,
        gvr: KubernetesGroupVersionResource,
        *,
        namespace: str | None = None,
        label_selector: str | None = None,
        field_selector: str | None = None,
        resource_version: str | None = None,
        domain: KubernetesDomain = KubernetesDomain.API,
    ) -> KubernetesListResult:
        """Collect a complete paginated resource list."""

        items: list[
            Mapping[str, Any]
        ] = []

        observations: list[
            KubernetesAPIObservation
        ] = []

        issues: list[
            KubernetesCollectorIssue
        ] = []

        page_count = 0
        final_resource_version: (
            str
            | None
        ) = None

        remaining_item_count: (
            int
            | None
        ) = None

        complete = True

        try:
            for page in self.list_pages(
                gvr,
                namespace=namespace,
                label_selector=(
                    label_selector
                ),
                field_selector=(
                    field_selector
                ),
                resource_version=(
                    resource_version
                ),
                domain=domain,
            ):
                page_count += 1

                items.extend(
                    page.items
                )

                observations.append(
                    page.observation
                )

                final_resource_version = (
                    page.metadata.resource_version
                    or final_resource_version
                )

                remaining_item_count = (
                    page.metadata.remaining_item_count
                )

        except ApiException as error:
            complete = False

            observed_at = utc_now()

            issue = _issue_for_api_error(
                domain=domain,
                operation="list",
                gvr=gvr,
                namespace=namespace,
                error=error,
                observed_at=(
                    observed_at
                ),
            )

            issues.append(issue)

            status = getattr(
                error,
                "status",
                None,
            )

            observations.append(
                KubernetesAPIObservation(
                    operation="list",
                    gvr=gvr,
                    namespace=namespace,
                    started_at=observed_at,
                    finished_at=(
                        observed_at
                    ),
                    duration_seconds=0.0,
                    outcome=(
                        access_outcome_from_status(
                            status
                        )
                    ),
                    status_code=status,
                    error_type=(
                        type(error).__name__
                    ),
                    error_message=(
                        _api_exception_body(
                            error
                        )
                    ),
                )
            )

        except KubernetesResponseLimitError as error:
            complete = False

            issues.append(
                KubernetesCollectorIssue(
                    domain=domain,
                    code=(
                        "list_"
                        + gvr.resource
                        + "_limit_reached"
                    ),
                    message=str(error),
                    severity=(
                        KubernetesIssueSeverity.WARNING
                    ),
                    observed_at=utc_now(),
                    api_group=gvr.group,
                    api_version=gvr.version,
                    api_resource=(
                        gvr.resource
                    ),
                    namespace=namespace,
                    access_outcome=(
                        KubernetesAccessOutcome.ERROR
                    ),
                    retryable=False,
                    attributes={
                        "item_count": (
                            len(items)
                        ),
                        "page_count": (
                            page_count
                        ),
                    },
                )
            )

        return KubernetesListResult(
            gvr=gvr,
            namespace=namespace,
            items=tuple(items),
            metadata=(
                KubernetesListMetadata(
                    resource_version=(
                        final_resource_version
                    ),
                    remaining_item_count=(
                        remaining_item_count
                    ),
                    item_count=len(items),
                    page_count=page_count,
                )
            ),
            observations=tuple(
                observations
            ),
            issues=tuple(issues),
            complete=complete,
        )

    # ------------------------------------------------------------------
    # Discovery
    # ------------------------------------------------------------------

    def discover(
        self,
    ) -> KubernetesDiscoveryResult:
        """Discover core and aggregated Kubernetes API resources."""

        resources: list[
            KubernetesGroupVersionResource
        ] = []

        observations: list[
            KubernetesAPIObservation
        ] = []

        issues: list[
            KubernetesCollectorIssue
        ] = []

        preferred_versions: dict[
            str,
            str
        ] = {}

        core_versions, core_observation, core_issue = (
            self._discover_core_versions()
        )

        observations.append(
            core_observation
        )

        if core_issue is not None:
            issues.append(core_issue)

        for version in core_versions:
            (
                selected_resources,
                observation,
                issue,
            ) = self._discover_group_version(
                group="",
                version=version,
                preferred=(
                    version == "v1"
                ),
            )

            resources.extend(
                selected_resources
            )

            observations.append(
                observation
            )

            if issue is not None:
                issues.append(issue)

        groups, group_observation, group_issue = (
            self._discover_api_groups()
        )

        observations.append(
            group_observation
        )

        if group_issue is not None:
            issues.append(
                group_issue
            )

        for group in groups:
            name = bounded_text(
                group.get("name")
            )

            if not name:
                continue

            preferred = group.get(
                "preferredVersion",
                {},
            )

            if isinstance(
                preferred,
                Mapping,
            ):
                preferred_version = (
                    bounded_text(
                        preferred.get(
                            "version"
                        )
                    )
                )

                if preferred_version:
                    preferred_versions[
                        name
                    ] = preferred_version

            versions = group.get(
                "versions",
                (),
            )

            if not isinstance(
                versions,
                list,
            ):
                continue

            for value in versions:
                if not isinstance(
                    value,
                    Mapping,
                ):
                    continue

                version = bounded_text(
                    value.get("version")
                )

                if not version:
                    continue

                (
                    selected_resources,
                    observation,
                    issue,
                ) = self._discover_group_version(
                    group=name,
                    version=version,
                    preferred=(
                        version
                        == preferred_versions.get(
                            name
                        )
                    ),
                )

                resources.extend(
                    selected_resources
                )

                observations.append(
                    observation
                )

                if issue is not None:
                    issues.append(issue)

                if (
                    len(resources)
                    >= MAX_DISCOVERED_RESOURCES
                ):
                    issues.append(
                        KubernetesCollectorIssue(
                            domain=(
                                KubernetesDomain.API
                            ),
                            code=(
                                "discovery_resource_limit_reached"
                            ),
                            message=(
                                "The Kubernetes API "
                                "discovery resource limit "
                                "was reached."
                            ),
                            severity=(
                                KubernetesIssueSeverity.WARNING
                            ),
                            observed_at=utc_now(),
                            attributes={
                                "limit": (
                                    MAX_DISCOVERED_RESOURCES
                                ),
                            },
                        )
                    )

                    return KubernetesDiscoveryResult(
                        resources=tuple(
                            resources[
                                :MAX_DISCOVERED_RESOURCES
                            ]
                        ),
                        preferred_versions=(
                            preferred_versions
                        ),
                        observations=tuple(
                            observations
                        ),
                        issues=tuple(issues),
                    )

        unique: dict[
            tuple[
                str,
                str,
                str,
            ],
            KubernetesGroupVersionResource,
        ] = {}

        for resource in resources:
            unique[
                (
                    resource.group,
                    resource.version,
                    resource.resource,
                )
            ] = resource

        return KubernetesDiscoveryResult(
            resources=tuple(
                sorted(
                    unique.values(),
                    key=lambda item: (
                        item.group,
                        item.version,
                        item.resource,
                    ),
                )
            ),
            preferred_versions=(
                preferred_versions
            ),
            observations=tuple(
                observations
            ),
            issues=tuple(issues),
        )

    def _discover_core_versions(
        self,
    ) -> tuple[
        tuple[str, ...],
        KubernetesAPIObservation,
        KubernetesCollectorIssue | None,
    ]:
        """Discover core API versions."""

        placeholder = (
            KubernetesGroupVersionResource(
                group="",
                version="v1",
                resource="",
            )
        )

        started_at = utc_now()
        monotonic_start = time.monotonic()

        try:
            value, status, _ = (
                self._request(
                    path="/api",
                    method="GET",
                )
            )

            versions = tuple(
                str(item)
                for item in value.get(
                    "versions",
                    (),
                )
                if item
            )

            finished_at = utc_now()

            return (
                versions or ("v1",),
                KubernetesAPIObservation(
                    operation="discover",
                    gvr=placeholder,
                    started_at=started_at,
                    finished_at=(
                        finished_at
                    ),
                    duration_seconds=(
                        time.monotonic()
                        - monotonic_start
                    ),
                    outcome=(
                        KubernetesAccessOutcome.ALLOWED
                    ),
                    status_code=status,
                    attributes={
                        "path": "/api",
                    },
                ),
                None,
            )

        except ApiException as error:
            finished_at = utc_now()

            issue = _issue_for_api_error(
                domain=KubernetesDomain.API,
                operation="discover",
                gvr=placeholder,
                namespace=None,
                error=error,
                observed_at=finished_at,
            )

            return (
                ("v1",),
                KubernetesAPIObservation(
                    operation="discover",
                    gvr=placeholder,
                    started_at=started_at,
                    finished_at=(
                        finished_at
                    ),
                    duration_seconds=(
                        time.monotonic()
                        - monotonic_start
                    ),
                    outcome=(
                        access_outcome_from_status(
                            getattr(
                                error,
                                "status",
                                None,
                            )
                        )
                    ),
                    status_code=(
                        getattr(
                            error,
                            "status",
                            None,
                        )
                    ),
                    error_type=(
                        type(error).__name__
                    ),
                    error_message=(
                        _api_exception_body(
                            error
                        )
                    ),
                    attributes={
                        "path": "/api",
                    },
                ),
                issue,
            )

    def _discover_api_groups(
        self,
    ) -> tuple[
        tuple[
            Mapping[str, Any],
            ...
        ],
        KubernetesAPIObservation,
        KubernetesCollectorIssue | None,
    ]:
        """Discover named API groups."""

        placeholder = (
            KubernetesGroupVersionResource(
                group="discovery.k8s.io",
                version="v1",
                resource="api-groups",
            )
        )

        started_at = utc_now()
        monotonic_start = time.monotonic()

        try:
            value, status, _ = (
                self._request(
                    path="/apis",
                    method="GET",
                )
            )

            groups = tuple(
                MappingProxyType(
                    dict(item)
                )
                for item in value.get(
                    "groups",
                    (),
                )
                if isinstance(
                    item,
                    Mapping,
                )
            )

            finished_at = utc_now()

            return (
                groups,
                KubernetesAPIObservation(
                    operation="discover",
                    gvr=placeholder,
                    started_at=started_at,
                    finished_at=(
                        finished_at
                    ),
                    duration_seconds=(
                        time.monotonic()
                        - monotonic_start
                    ),
                    outcome=(
                        KubernetesAccessOutcome.ALLOWED
                    ),
                    status_code=status,
                    attributes={
                        "path": "/apis",
                    },
                ),
                None,
            )

        except ApiException as error:
            finished_at = utc_now()

            issue = _issue_for_api_error(
                domain=KubernetesDomain.API,
                operation="discover",
                gvr=placeholder,
                namespace=None,
                error=error,
                observed_at=finished_at,
            )

            return (
                (),
                KubernetesAPIObservation(
                    operation="discover",
                    gvr=placeholder,
                    started_at=started_at,
                    finished_at=(
                        finished_at
                    ),
                    duration_seconds=(
                        time.monotonic()
                        - monotonic_start
                    ),
                    outcome=(
                        access_outcome_from_status(
                            getattr(
                                error,
                                "status",
                                None,
                            )
                        )
                    ),
                    status_code=(
                        getattr(
                            error,
                            "status",
                            None,
                        )
                    ),
                    error_type=(
                        type(error).__name__
                    ),
                    error_message=(
                        _api_exception_body(
                            error
                        )
                    ),
                    attributes={
                        "path": "/apis",
                    },
                ),
                issue,
            )

    def _discover_group_version(
        self,
        *,
        group: str,
        version: str,
        preferred: bool,
    ) -> tuple[
        tuple[
            KubernetesGroupVersionResource,
            ...
        ],
        KubernetesAPIObservation,
        KubernetesCollectorIssue | None,
    ]:
        """Discover resources under one API group/version."""

        placeholder = (
            KubernetesGroupVersionResource(
                group=group,
                version=version,
                resource="api-resources",
            )
        )

        path = (
            (
                "/apis/"
                + quote(
                    group,
                    safe="",
                )
                + "/"
                + quote(
                    version,
                    safe="",
                )
            )
            if group
            else (
                "/api/"
                + quote(
                    version,
                    safe="",
                )
            )
        )

        started_at = utc_now()
        monotonic_start = time.monotonic()

        try:
            value, status, _ = (
                self._request(
                    path=path,
                    method="GET",
                )
            )

            output: list[
                KubernetesGroupVersionResource
            ] = []

            for item in value.get(
                "resources",
                (),
            ):
                if not isinstance(
                    item,
                    Mapping,
                ):
                    continue

                name = bounded_text(
                    item.get("name")
                )

                if (
                    not name
                    or "/" in name
                ):
                    # Skip subresources such as pods/status.
                    continue

                namespaced = item.get(
                    "namespaced"
                )

                output.append(
                    KubernetesGroupVersionResource(
                        group=group,
                        version=version,
                        resource=name,
                        kind=bounded_text(
                            item.get("kind")
                        ),
                        scope=(
                            KubernetesResourceScope.NAMESPACED
                            if namespaced is True
                            else KubernetesResourceScope.CLUSTER
                            if namespaced is False
                            else KubernetesResourceScope.UNKNOWN
                        ),
                        namespaced=(
                            namespaced
                            if isinstance(
                                namespaced,
                                bool,
                            )
                            else None
                        ),
                        verbs=tuple(
                            str(value)
                            for value in item.get(
                                "verbs",
                                (),
                            )
                            or ()
                        ),
                        short_names=tuple(
                            str(value)
                            for value in item.get(
                                "shortNames",
                                (),
                            )
                            or ()
                        ),
                        categories=tuple(
                            str(value)
                            for value in item.get(
                                "categories",
                                (),
                            )
                            or ()
                        ),
                        preferred=preferred,
                    )
                )

            finished_at = utc_now()

            return (
                tuple(output),
                KubernetesAPIObservation(
                    operation="discover",
                    gvr=placeholder,
                    started_at=started_at,
                    finished_at=(
                        finished_at
                    ),
                    duration_seconds=(
                        time.monotonic()
                        - monotonic_start
                    ),
                    outcome=(
                        KubernetesAccessOutcome.ALLOWED
                    ),
                    status_code=status,
                    attributes={
                        "path": path,
                        "resource_count": (
                            len(output)
                        ),
                    },
                ),
                None,
            )

        except ApiException as error:
            finished_at = utc_now()

            issue = _issue_for_api_error(
                domain=KubernetesDomain.API,
                operation="discover",
                gvr=placeholder,
                namespace=None,
                error=error,
                observed_at=finished_at,
            )

            return (
                (),
                KubernetesAPIObservation(
                    operation="discover",
                    gvr=placeholder,
                    started_at=started_at,
                    finished_at=(
                        finished_at
                    ),
                    duration_seconds=(
                        time.monotonic()
                        - monotonic_start
                    ),
                    outcome=(
                        access_outcome_from_status(
                            getattr(
                                error,
                                "status",
                                None,
                            )
                        )
                    ),
                    status_code=(
                        getattr(
                            error,
                            "status",
                            None,
                        )
                    ),
                    error_type=(
                        type(error).__name__
                    ),
                    error_message=(
                        _api_exception_body(
                            error
                        )
                    ),
                    attributes={
                        "path": path,
                    },
                ),
                issue,
            )


# ---------------------------------------------------------------------------
# Cluster identity helpers
# ---------------------------------------------------------------------------

def certificate_authority_hash(
    path: str | None,
) -> str | None:
    """Hash a CA certificate without retaining its content."""

    if not path:
        return None

    selected = Path(path)

    try:
        content = selected.read_bytes()

    except (
        FileNotFoundError,
        PermissionError,
        OSError,
    ):
        return None

    return hashlib.sha256(
        content
    ).hexdigest()


def stable_cluster_id(
    *,
    server: str | None,
    certificate_authority_hash_value: str | None = None,
    context: str | None = None,
) -> str:
    """Build a stable cluster identity from non-secret connection data."""

    material = "|".join(
        (
            server or "",
            certificate_authority_hash_value
            or "",
            context or "",
        )
    )

    digest = hashlib.sha256(
        material.encode(
            "utf-8",
            errors="replace",
        )
    ).hexdigest()[:32]

    return (
        "kubernetes/"
        + digest
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "KUBERNETES_CLIENT_AVAILABLE",
    "KubernetesAPIClient",
    "KubernetesAuthenticationError",
    "KubernetesClientConfig",
    "KubernetesClientError",
    "KubernetesConnectionInfo",
    "KubernetesDependencyError",
    "KubernetesDiscoveryResult",
    "KubernetesListResult",
    "KubernetesPage",
    "KubernetesResponseLimitError",
    "access_outcome_from_status",
    "certificate_authority_hash",
    "filter_metadata",
    "object_metadata",
    "sanitize_api_object",
    "sanitize_config_map",
    "sanitize_owner_reference",
    "sanitize_secret",
    "stable_cluster_id",
]
