"""
Canonical relationship normalization for the OSHA cloud collector.

This module converts provider-native references and relationship records into
provider-neutral CloudRelationship objects.

It provides:

- relationship-type normalization
- canonical/native resource-reference resolution
- relationship confidence validation
- evidence normalization
- safe attribute normalization
- unresolved endpoint reporting
- duplicate-edge detection
- self-reference protection
- batch normalization
- canonical CloudRelationship construction

Provider adapters should emit normalized relationship inputs rather than
constructing topology edges independently.

Security boundary:

Relationship evidence and attributes must never contain credentials, tokens,
passwords, private keys, authorization headers, message bodies, or customer
payloads.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Any

from ..core.models import (
    CloudRelationship,
    CloudResource,
    RelationshipType,
    ResourceRef,
)
from .context import (
    NormalizationContext,
    NormalizationInputKind,
    NormalizationWarning,
    NormalizationWarningCode,
)
from .identifiers import (
    is_canonical_resource_id,
)
from .values import (
    normalize_float,
    normalize_safe_attributes,
    normalize_string,
    normalize_string_tuple,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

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
    value: str | None,
) -> str | None:
    """Normalize optional text."""

    if value is None:
        return None

    value = value.strip()

    return (
        value
        if value
        else None
    )


def _freeze_mapping(
    values: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    """Return an immutable shallow mapping."""

    if not values:
        return MappingProxyType({})

    return MappingProxyType(
        dict(values)
    )


def _enum_member(
    enum_type: type[Enum],
    *names: str,
) -> Enum | None:
    """Return the first enum member available by name."""

    for name in names:
        if hasattr(
            enum_type,
            name,
        ):
            return getattr(
                enum_type,
                name,
            )

    return None


def _default_relationship_type() -> RelationshipType:
    """Return a safe generic relationship type."""

    member = _enum_member(
        RelationshipType,
        "DEPENDS_ON",
        "RELATED_TO",
        "CONNECTED_TO",
        "UNKNOWN",
    )

    if member is not None:
        return member

    return next(
        iter(
            RelationshipType
        )
    )


# ---------------------------------------------------------------------------
# Semantic relationship
# ---------------------------------------------------------------------------

class RelationshipSemantic(str, Enum):
    """
    Stable semantic relationship vocabulary.

    These values remain available even when core.models.RelationshipType
    does not yet expose the corresponding specialized enum member.
    """

    DEPENDS_ON = "depends_on"

    ROUTES_TO = "routes_to"

    CONNECTED_TO = "connected_to"

    ATTACHED_TO = "attached_to"

    BELONGS_TO = "belongs_to"

    CONTAINS = "contains"

    MEMBER_OF = "member_of"

    ASSIGNED_TO = "assigned_to"

    GRANTS_ACCESS_TO = "grants_access_to"

    GOVERNED_BY = "governed_by"

    TRUSTS = "trusts"

    OWNS = "owns"

    SECURED_BY = "secured_by"

    BACKED_BY = "backed_by"

    REPLICATES_TO = "replicates_to"

    PUBLISHES_TO = "publishes_to"

    CONSUMES_FROM = "consumes_from"

    TRIGGERS = "triggers"

    READS_FROM = "reads_from"

    WRITES_TO = "writes_to"

    CALLS = "calls"

    HOSTED_ON = "hosted_on"

    EXPOSES = "exposes"

    RESOLVES_TO = "resolves_to"

    PEERS_WITH = "peers_with"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Resolution state
# ---------------------------------------------------------------------------

class RelationshipResolutionState(str, Enum):
    """Resolution outcome for a relationship endpoint."""

    RESOLVED = "resolved"

    EXTERNAL = "external"

    UNRESOLVED = "unresolved"


# ---------------------------------------------------------------------------
# Relationship aliases
# ---------------------------------------------------------------------------

RELATIONSHIP_ALIASES: Mapping[
    str,
    RelationshipSemantic,
] = MappingProxyType(
    {
        "depends on":
            RelationshipSemantic.DEPENDS_ON,
        "dependency":
            RelationshipSemantic.DEPENDS_ON,
        "uses":
            RelationshipSemantic.DEPENDS_ON,
        "requires":
            RelationshipSemantic.DEPENDS_ON,

        "routes to":
            RelationshipSemantic.ROUTES_TO,
        "forwards to":
            RelationshipSemantic.ROUTES_TO,
        "targets":
            RelationshipSemantic.ROUTES_TO,

        "connected to":
            RelationshipSemantic.CONNECTED_TO,
        "connects to":
            RelationshipSemantic.CONNECTED_TO,
        "network connected":
            RelationshipSemantic.CONNECTED_TO,

        "attached to":
            RelationshipSemantic.ATTACHED_TO,
        "mounted on":
            RelationshipSemantic.ATTACHED_TO,

        "belongs to":
            RelationshipSemantic.BELONGS_TO,
        "part of":
            RelationshipSemantic.BELONGS_TO,

        "contains":
            RelationshipSemantic.CONTAINS,
        "includes":
            RelationshipSemantic.CONTAINS,

        "member of":
            RelationshipSemantic.MEMBER_OF,
        "membership":
            RelationshipSemantic.MEMBER_OF,

        "assigned to":
            RelationshipSemantic.ASSIGNED_TO,
        "role assignment":
            RelationshipSemantic.ASSIGNED_TO,

        "grants access to":
            RelationshipSemantic.GRANTS_ACCESS_TO,
        "allows access to":
            RelationshipSemantic.GRANTS_ACCESS_TO,

        "governed by":
            RelationshipSemantic.GOVERNED_BY,
        "policy attached":
            RelationshipSemantic.GOVERNED_BY,

        "trusts":
            RelationshipSemantic.TRUSTS,
        "federates with":
            RelationshipSemantic.TRUSTS,

        "owns":
            RelationshipSemantic.OWNS,
        "owner of":
            RelationshipSemantic.OWNS,

        "secured by":
            RelationshipSemantic.SECURED_BY,
        "protected by":
            RelationshipSemantic.SECURED_BY,

        "backed by":
            RelationshipSemantic.BACKED_BY,
        "snapshot of":
            RelationshipSemantic.BACKED_BY,

        "replicates to":
            RelationshipSemantic.REPLICATES_TO,
        "replicated to":
            RelationshipSemantic.REPLICATES_TO,
        "copies to":
            RelationshipSemantic.REPLICATES_TO,

        "publishes to":
            RelationshipSemantic.PUBLISHES_TO,
        "produces to":
            RelationshipSemantic.PUBLISHES_TO,

        "consumes from":
            RelationshipSemantic.CONSUMES_FROM,
        "subscribes to":
            RelationshipSemantic.CONSUMES_FROM,

        "triggers":
            RelationshipSemantic.TRIGGERS,
        "invokes":
            RelationshipSemantic.TRIGGERS,

        "reads from":
            RelationshipSemantic.READS_FROM,

        "writes to":
            RelationshipSemantic.WRITES_TO,

        "calls":
            RelationshipSemantic.CALLS,

        "hosted on":
            RelationshipSemantic.HOSTED_ON,
        "runs on":
            RelationshipSemantic.HOSTED_ON,

        "exposes":
            RelationshipSemantic.EXPOSES,
        "publishes endpoint":
            RelationshipSemantic.EXPOSES,

        "resolves to":
            RelationshipSemantic.RESOLVES_TO,
        "dns resolves to":
            RelationshipSemantic.RESOLVES_TO,

        "peers with":
            RelationshipSemantic.PEERS_WITH,
        "peered with":
            RelationshipSemantic.PEERS_WITH,
    }
)


# ---------------------------------------------------------------------------
# Core relationship mapping
# ---------------------------------------------------------------------------

RELATIONSHIP_TYPE_NAMES: Mapping[
    RelationshipSemantic,
    tuple[str, ...],
] = MappingProxyType(
    {
        RelationshipSemantic.DEPENDS_ON: (
            "DEPENDS_ON",
        ),
        RelationshipSemantic.ROUTES_TO: (
            "ROUTES_TO",
        ),
        RelationshipSemantic.CONNECTED_TO: (
            "CONNECTED_TO",
        ),
        RelationshipSemantic.ATTACHED_TO: (
            "ATTACHED_TO",
        ),
        RelationshipSemantic.BELONGS_TO: (
            "BELONGS_TO",
        ),
        RelationshipSemantic.CONTAINS: (
            "CONTAINS",
        ),
        RelationshipSemantic.MEMBER_OF: (
            "MEMBER_OF",
        ),
        RelationshipSemantic.ASSIGNED_TO: (
            "ASSIGNED_TO",
        ),
        RelationshipSemantic.GRANTS_ACCESS_TO: (
            "GRANTS_ACCESS_TO",
        ),
        RelationshipSemantic.GOVERNED_BY: (
            "GOVERNED_BY",
        ),
        RelationshipSemantic.TRUSTS: (
            "TRUSTS",
        ),
        RelationshipSemantic.OWNS: (
            "OWNS",
        ),
        RelationshipSemantic.SECURED_BY: (
            "SECURED_BY",
        ),
        RelationshipSemantic.BACKED_BY: (
            "BACKED_BY",
        ),
        RelationshipSemantic.REPLICATES_TO: (
            "REPLICATES_TO",
        ),
        RelationshipSemantic.PUBLISHES_TO: (
            "PUBLISHES_TO",
        ),
        RelationshipSemantic.CONSUMES_FROM: (
            "CONSUMES_FROM",
        ),
        RelationshipSemantic.TRIGGERS: (
            "TRIGGERS",
        ),
        RelationshipSemantic.READS_FROM: (
            "READS_FROM",
        ),
        RelationshipSemantic.WRITES_TO: (
            "WRITES_TO",
        ),
        RelationshipSemantic.CALLS: (
            "CALLS",
        ),
        RelationshipSemantic.HOSTED_ON: (
            "HOSTED_ON",
        ),
        RelationshipSemantic.EXPOSES: (
            "EXPOSES",
        ),
        RelationshipSemantic.RESOLVES_TO: (
            "RESOLVES_TO",
        ),
        RelationshipSemantic.PEERS_WITH: (
            "PEERS_WITH",
        ),
        RelationshipSemantic.UNKNOWN: (
            "UNKNOWN",
            "RELATED_TO",
            "DEPENDS_ON",
        ),
    }
)


# ---------------------------------------------------------------------------
# Relationship endpoint
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class RelationshipEndpoint:
    """
    Relationship endpoint reference.

    identifier may be either a canonical resource ID or provider-native ID.
    resource may be supplied directly when already resolved.
    """

    identifier: str | None = None

    resource: ResourceRef | None = None

    external: bool = False

    label: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "identifier",
            _optional_text(
                self.identifier
            ),
        )

        object.__setattr__(
            self,
            "label",
            _optional_text(
                self.label
            ),
        )

        if (
            self.identifier is None
            and self.resource is None
        ):
            raise ValueError(
                "relationship endpoint requires "
                "identifier or resource"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Resolved endpoint
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ResolvedRelationshipEndpoint:
    """Resolved relationship endpoint."""

    state: RelationshipResolutionState

    identifier: str

    resource: ResourceRef | None = None

    label: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "identifier",
            _require_text(
                "identifier",
                self.identifier,
            ),
        )

        object.__setattr__(
            self,
            "label",
            _optional_text(
                self.label
            ),
        )

        if (
            self.state
            == RelationshipResolutionState.RESOLVED
            and self.resource is None
        ):
            raise ValueError(
                "resolved endpoint requires "
                "resource reference"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Unresolved relationship
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class UnresolvedRelationship:
    """Relationship that could not be fully resolved."""

    source_identifier: str

    target_identifier: str

    semantic: RelationshipSemantic

    reason: str

    source_state: RelationshipResolutionState

    target_state: RelationshipResolutionState

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "source_identifier",
            "target_identifier",
            "reason",
        ):
            object.__setattr__(
                self,
                name,
                _require_text(
                    name,
                    getattr(
                        self,
                        name,
                    ),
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
# Relationship input
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class RelationshipNormalizationInput:
    """Provider-neutral relationship normalization input."""

    source: RelationshipEndpoint

    target: RelationshipEndpoint

    relationship: (
        RelationshipType
        | RelationshipSemantic
        | str
    )

    confidence: Any = 1.0

    evidence: Any = ()

    attributes: Any = None

    source_operation: str | None = None

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "source_operation",
            _optional_text(
                self.source_operation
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
# Relationship result
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class RelationshipNormalizationResult:
    """Normalized relationship result."""

    relationship: CloudRelationship | None

    semantic: RelationshipSemantic

    source: ResolvedRelationshipEndpoint

    target: ResolvedRelationshipEndpoint

    context: NormalizationContext

    unresolved: UnresolvedRelationship | None = None

    duplicate: bool = False

    def __post_init__(self) -> None:
        if (
            self.relationship is None
            and self.unresolved is None
            and not self.duplicate
        ):
            raise ValueError(
                "relationship result must contain "
                "relationship, unresolved item, "
                "or duplicate marker"
            )

    @property
    def resolved(
        self,
    ) -> bool:
        """Return whether a canonical relationship was emitted."""

        return (
            self.relationship is not None
        )

    @property
    def warnings(
        self,
    ) -> tuple[
        NormalizationWarning,
        ...
    ]:
        """Return normalization warnings."""

        return self.context.warnings


# ---------------------------------------------------------------------------
# Resource index
# ---------------------------------------------------------------------------

class RelationshipResourceIndex:
    """Resolve canonical and provider-native resource identifiers."""

    __slots__ = (
        "_canonical",
        "_native",
        "_ambiguous_native",
    )

    def __init__(
        self,
        resources: Iterable[
            CloudResource
        ] = (),
    ) -> None:
        self._canonical: dict[
            str,
            CloudResource,
        ] = {}

        self._native: dict[
            str,
            CloudResource,
        ] = {}

        self._ambiguous_native: set[
            str
        ] = set()

        self.extend(
            resources
        )

    def add(
        self,
        resource: CloudResource,
    ) -> None:
        """Register one canonical cloud resource."""

        self._canonical[
            resource.resource_id
        ] = resource

        native_id = (
            resource.native_id
        )

        existing = (
            self._native.get(
                native_id
            )
        )

        if (
            existing is not None
            and existing.resource_id
            != resource.resource_id
        ):
            self._ambiguous_native.add(
                native_id
            )

            return

        self._native[
            native_id
        ] = resource

    def extend(
        self,
        resources: Iterable[
            CloudResource
        ],
    ) -> None:
        """Register several resources."""

        for resource in resources:
            self.add(
                resource
            )

    def resolve(
        self,
        identifier: str,
    ) -> CloudResource | None:
        """Resolve canonical or unambiguous native identifier."""

        identifier = _require_text(
            "identifier",
            identifier,
        )

        canonical = (
            self._canonical.get(
                identifier
            )
        )

        if canonical is not None:
            return canonical

        if (
            identifier
            in self._ambiguous_native
        ):
            return None

        return self._native.get(
            identifier
        )

    def ambiguous(
        self,
        identifier: str,
    ) -> bool:
        """Return whether native identifier maps to several resources."""

        return (
            identifier
            in self._ambiguous_native
        )

    def __len__(
        self,
    ) -> int:
        return len(
            self._canonical
        )


# ---------------------------------------------------------------------------
# Relationship normalizer
# ---------------------------------------------------------------------------

class RelationshipNormalizer:
    """Normalize provider relationship records."""

    __slots__ = (
        "_context",
        "_index",
        "_seen",
    )

    def __init__(
        self,
        context: NormalizationContext,
        *,
        resources: Iterable[
            CloudResource
        ] = (),
        index: RelationshipResourceIndex | None = None,
    ) -> None:
        self._context = context.child(
            input_kind=(
                NormalizationInputKind.RELATIONSHIP
            ),
        )

        if index is not None:
            self._index = index

        else:
            self._index = (
                RelationshipResourceIndex(
                    resources
                )
            )

        self._seen: set[
            tuple[
                str,
                str,
                str,
            ]
        ] = set()

    @property
    def context(
        self,
    ) -> NormalizationContext:
        """Return root relationship context."""

        return self._context

    @property
    def index(
        self,
    ) -> RelationshipResourceIndex:
        """Return resource-resolution index."""

        return self._index

    # ------------------------------------------------------------------
    # Main normalization
    # ------------------------------------------------------------------

    def normalize(
        self,
        value: RelationshipNormalizationInput,
    ) -> RelationshipNormalizationResult:
        """Normalize one relationship record."""

        context = self._context

        if value.source_operation:
            context = context.with_provenance(
                source_operation=(
                    value.source_operation
                ),
            )

        semantic, relationship_type, context = (
            self.normalize_relationship_type(
                value.relationship,
                context=context,
            )
        )

        source, context = self._resolve_endpoint(
            value.source,
            context=context,
            field="source",
        )

        target, context = self._resolve_endpoint(
            value.target,
            context=context,
            field="target",
        )

        confidence, context = normalize_float(
            value.confidence,
            context=context,
            field="confidence",
            default=1.0,
            minimum=0.0,
            maximum=1.0,
        )

        if confidence is None:
            confidence = 1.0

        evidence, context = normalize_string_tuple(
            value.evidence,
            context=context,
            field="evidence",
            unique=True,
        )

        attributes, context = (
            normalize_safe_attributes(
                value.attributes,
                context=context,
                field="relationship_attributes",
            )
        )

        metadata, context = (
            normalize_safe_attributes(
                value.metadata,
                context=context,
                field="relationship_metadata",
            )
        )

        canonical_attributes = dict(
            attributes
        )

        canonical_attributes.update(
            {
                "normalization.semantic": (
                    semantic.value
                ),
                "normalization.collection_id": (
                    context.collection_id
                ),
                "normalization.source.state": (
                    source.state.value
                ),
                "normalization.target.state": (
                    target.state.value
                ),
            }
        )

        for key, item in metadata.items():
            canonical_attributes[
                "normalization."
                + key
            ] = item

        if (
            source.state
            != RelationshipResolutionState.RESOLVED
            or target.state
            != RelationshipResolutionState.RESOLVED
        ):
            unresolved = (
                UnresolvedRelationship(
                    source_identifier=(
                        source.identifier
                    ),
                    target_identifier=(
                        target.identifier
                    ),
                    semantic=semantic,
                    reason=(
                        "one or more relationship "
                        "endpoints could not be resolved"
                    ),
                    source_state=(
                        source.state
                    ),
                    target_state=(
                        target.state
                    ),
                    attributes=(
                        canonical_attributes
                    ),
                )
            )

            context = context.warn(
                NormalizationWarningCode.UNRESOLVED_REFERENCE,
                (
                    "Relationship was not emitted "
                    "because one or more endpoints "
                    "could not be resolved."
                ),
                attributes={
                    "source_identifier": (
                        source.identifier
                    ),
                    "target_identifier": (
                        target.identifier
                    ),
                    "semantic": (
                        semantic.value
                    ),
                },
            )

            return RelationshipNormalizationResult(
                relationship=None,
                semantic=semantic,
                source=source,
                target=target,
                context=context,
                unresolved=unresolved,
            )

        assert source.resource is not None
        assert target.resource is not None

        if (
            source.resource.resource_id
            == target.resource.resource_id
        ):
            unresolved = (
                UnresolvedRelationship(
                    source_identifier=(
                        source.identifier
                    ),
                    target_identifier=(
                        target.identifier
                    ),
                    semantic=semantic,
                    reason=(
                        "self-referential relationship "
                        "was not emitted"
                    ),
                    source_state=(
                        source.state
                    ),
                    target_state=(
                        target.state
                    ),
                    attributes=(
                        canonical_attributes
                    ),
                )
            )

            context = context.warn(
                NormalizationWarningCode.INVALID_VALUE,
                (
                    "Self-referential relationship "
                    "was not emitted."
                ),
                field="relationship",
                attributes={
                    "resource_id": (
                        source.resource.resource_id
                    ),
                    "semantic": (
                        semantic.value
                    ),
                },
            )

            return RelationshipNormalizationResult(
                relationship=None,
                semantic=semantic,
                source=source,
                target=target,
                context=context,
                unresolved=unresolved,
            )

        key = (
            source.resource.resource_id,
            target.resource.resource_id,
            semantic.value,
        )

        if key in self._seen:
            context = context.warn(
                NormalizationWarningCode.DUPLICATE,
                (
                    "Duplicate relationship was "
                    "not emitted."
                ),
                attributes={
                    "source_resource_id": (
                        source.resource.resource_id
                    ),
                    "target_resource_id": (
                        target.resource.resource_id
                    ),
                    "semantic": (
                        semantic.value
                    ),
                },
            )

            return RelationshipNormalizationResult(
                relationship=None,
                semantic=semantic,
                source=source,
                target=target,
                context=context,
                duplicate=True,
            )

        self._seen.add(
            key
        )

        if not evidence:
            evidence = (
                "normalized provider relationship",
            )

        relationship = (
            CloudRelationship(
                source=(
                    source.resource
                ),
                target=(
                    target.resource
                ),
                relationship=(
                    relationship_type
                ),
                confidence=(
                    confidence
                ),
                evidence=evidence,
                attributes=(
                    canonical_attributes
                ),
            )
        )

        return RelationshipNormalizationResult(
            relationship=relationship,
            semantic=semantic,
            source=source,
            target=target,
            context=context,
        )

    # ------------------------------------------------------------------
    # Endpoint resolution
    # ------------------------------------------------------------------

    def _resolve_endpoint(
        self,
        endpoint: RelationshipEndpoint,
        *,
        context: NormalizationContext,
        field: str,
    ) -> tuple[
        ResolvedRelationshipEndpoint,
        NormalizationContext,
    ]:
        """Resolve a relationship endpoint."""

        attributes, context = (
            normalize_safe_attributes(
                endpoint.attributes,
                context=context,
                field=(
                    field
                    + "_attributes"
                ),
            )
        )

        if endpoint.resource is not None:
            identifier = (
                endpoint.identifier
                or endpoint.resource.resource_id
            )

            return (
                ResolvedRelationshipEndpoint(
                    state=(
                        RelationshipResolutionState.RESOLVED
                    ),
                    identifier=identifier,
                    resource=(
                        endpoint.resource
                    ),
                    label=(
                        endpoint.label
                    ),
                    attributes=attributes,
                ),
                context,
            )

        assert endpoint.identifier is not None

        identifier, context = normalize_string(
            endpoint.identifier,
            context=context,
            field=field,
            required=True,
        )

        assert identifier is not None

        resource = self._index.resolve(
            identifier
        )

        if resource is not None:
            return (
                ResolvedRelationshipEndpoint(
                    state=(
                        RelationshipResolutionState.RESOLVED
                    ),
                    identifier=identifier,
                    resource=(
                        resource.ref
                    ),
                    label=(
                        endpoint.label
                    ),
                    attributes=attributes,
                ),
                context,
            )

        if self._index.ambiguous(
            identifier
        ):
            context = context.warn(
                NormalizationWarningCode.AMBIGUOUS_VALUE,
                (
                    f"Relationship {field} native "
                    "identifier matched multiple "
                    "resources."
                ),
                field=field,
                native_value=identifier,
            )

            state = (
                RelationshipResolutionState.UNRESOLVED
            )

        elif endpoint.external:
            state = (
                RelationshipResolutionState.EXTERNAL
            )

        else:
            state = (
                RelationshipResolutionState.UNRESOLVED
            )

        if (
            is_canonical_resource_id(
                identifier
            )
            and not endpoint.external
        ):
            context = context.warn(
                NormalizationWarningCode.UNRESOLVED_REFERENCE,
                (
                    f"Canonical relationship {field} "
                    "was absent from the resource index."
                ),
                field=field,
                native_value=identifier,
            )

        return (
            ResolvedRelationshipEndpoint(
                state=state,
                identifier=identifier,
                label=(
                    endpoint.label
                ),
                attributes=attributes,
            ),
            context,
        )

    # ------------------------------------------------------------------
    # Relationship type
    # ------------------------------------------------------------------

    @staticmethod
    def normalize_relationship_type(
        value: (
            RelationshipType
            | RelationshipSemantic
            | str
        ),
        *,
        context: NormalizationContext,
    ) -> tuple[
        RelationshipSemantic,
        RelationshipType,
        NormalizationContext,
    ]:
        """Normalize semantic and core relationship type."""

        if isinstance(
            value,
            RelationshipType,
        ):
            semantic = (
                RelationshipNormalizer._semantic_from_text(
                    value.value
                )
            )

            return (
                semantic,
                value,
                context,
            )

        if isinstance(
            value,
            RelationshipSemantic,
        ):
            semantic = value

        else:
            semantic = (
                RelationshipNormalizer._semantic_from_text(
                    str(
                        value
                    )
                )
            )

        core_names = (
            RELATIONSHIP_TYPE_NAMES.get(
                semantic,
                ()
            )
        )

        relationship_type = _enum_member(
            RelationshipType,
            *core_names,
        )

        if relationship_type is None:
            relationship_type = (
                _default_relationship_type()
            )

            context = context.warn(
                NormalizationWarningCode.UNSUPPORTED_VALUE,
                (
                    "Core RelationshipType does not "
                    "contain the specialized semantic; "
                    "a generic relationship type was used."
                ),
                field="relationship",
                native_value=(
                    semantic.value
                ),
                attributes={
                    "fallback": (
                        relationship_type.value
                    ),
                },
            )

        if (
            semantic
            == RelationshipSemantic.UNKNOWN
        ):
            context = context.warn(
                NormalizationWarningCode.UNKNOWN_VALUE,
                (
                    "Provider relationship type could "
                    "not be mapped to a known semantic."
                ),
                field="relationship",
                native_value=value,
            )

        return (
            semantic,
            relationship_type,
            context,
        )

    @staticmethod
    def _semantic_from_text(
        value: str,
    ) -> RelationshipSemantic:
        """Map text or enum value to stable semantic."""

        normalized = (
            value.strip()
            .lower()
            .replace(
                "-",
                "_",
            )
        )

        for semantic in (
            RelationshipSemantic
        ):
            if normalized in {
                semantic.value,
                semantic.name.lower(),
            }:
                return semantic

        alias_key = (
            normalized.replace(
                "_",
                " ",
            )
        )

        return RELATIONSHIP_ALIASES.get(
            alias_key,
            RelationshipSemantic.UNKNOWN,
        )


# ---------------------------------------------------------------------------
# Normalization batch
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class RelationshipNormalizationBatch:
    """Immutable relationship normalization batch."""

    results: tuple[
        RelationshipNormalizationResult,
        ...
    ]

    context: NormalizationContext

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "results",
            tuple(
                self.results
            ),
        )

    @property
    def relationships(
        self,
    ) -> tuple[
        CloudRelationship,
        ...
    ]:
        """Return emitted canonical relationships."""

        return tuple(
            result.relationship
            for result
            in self.results
            if result.relationship
            is not None
        )

    @property
    def unresolved(
        self,
    ) -> tuple[
        UnresolvedRelationship,
        ...
    ]:
        """Return unresolved relationship records."""

        return tuple(
            result.unresolved
            for result
            in self.results
            if result.unresolved
            is not None
        )

    @property
    def duplicates(
        self,
    ) -> int:
        """Return number of duplicate edges suppressed."""

        return sum(
            1
            for result
            in self.results
            if result.duplicate
        )

    @property
    def warnings(
        self,
    ) -> tuple[
        NormalizationWarning,
        ...
    ]:
        """Return deduplicated batch warnings."""

        selected: list[
            NormalizationWarning
        ] = []

        seen: set[
            tuple[
                str,
                str,
                str | None,
                str | None,
            ]
        ] = set()

        for result in self.results:
            for warning in result.warnings:
                key = (
                    warning.code.value,
                    warning.message,
                    warning.field,
                    warning.resource_id,
                )

                if key in seen:
                    continue

                seen.add(
                    key
                )

                selected.append(
                    warning
                )

        return tuple(
            selected
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return relationship normalization summary."""

        semantics = Counter(
            result.semantic.value
            for result
            in self.results
            if result.relationship
            is not None
        )

        return {
            "input_count": (
                len(
                    self.results
                )
            ),
            "relationship_count": (
                len(
                    self.relationships
                )
            ),
            "unresolved_count": (
                len(
                    self.unresolved
                )
            ),
            "duplicate_count": (
                self.duplicates
            ),
            "warning_count": (
                len(
                    self.warnings
                )
            ),
            "by_semantic": dict(
                sorted(
                    semantics.items()
                )
            ),
            "collection_id": (
                self.context.collection_id
            ),
        }


# ---------------------------------------------------------------------------
# Convenience functions
# ---------------------------------------------------------------------------

def normalize_relationship(
    context: NormalizationContext,
    *,
    resources: Iterable[
        CloudResource
    ] = (),
    source: (
        RelationshipEndpoint
        | ResourceRef
        | str
    ),
    target: (
        RelationshipEndpoint
        | ResourceRef
        | str
    ),
    relationship: (
        RelationshipType
        | RelationshipSemantic
        | str
    ),
    confidence: Any = 1.0,
    evidence: Any = (),
    attributes: Any = None,
    source_operation: str | None = None,
    metadata: Mapping[str, Any] | None = None,
) -> RelationshipNormalizationResult:
    """Normalize one provider relationship."""

    def endpoint(
        value: (
            RelationshipEndpoint
            | ResourceRef
            | str
        ),
    ) -> RelationshipEndpoint:
        if isinstance(
            value,
            RelationshipEndpoint,
        ):
            return value

        if isinstance(
            value,
            ResourceRef,
        ):
            return RelationshipEndpoint(
                resource=value
            )

        return RelationshipEndpoint(
            identifier=str(
                value
            )
        )

    return RelationshipNormalizer(
        context,
        resources=resources,
    ).normalize(
        RelationshipNormalizationInput(
            source=endpoint(
                source
            ),
            target=endpoint(
                target
            ),
            relationship=relationship,
            confidence=confidence,
            evidence=evidence,
            attributes=attributes,
            source_operation=(
                source_operation
            ),
            metadata=(
                metadata
                or {}
            ),
        )
    )


def normalize_relationships(
    context: NormalizationContext,
    values: Iterable[
        RelationshipNormalizationInput
    ],
    *,
    resources: Iterable[
        CloudResource
    ] = (),
) -> RelationshipNormalizationBatch:
    """Normalize several provider relationship records."""

    normalizer = RelationshipNormalizer(
        context,
        resources=resources,
    )

    results = tuple(
        normalizer.normalize(
            value
        )
        for value
        in values
    )

    return RelationshipNormalizationBatch(
        results=results,
        context=(
            normalizer.context
        ),
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "RELATIONSHIP_ALIASES",
    "RELATIONSHIP_TYPE_NAMES",
    "RelationshipEndpoint",
    "RelationshipNormalizationBatch",
    "RelationshipNormalizationInput",
    "RelationshipNormalizationResult",
    "RelationshipNormalizer",
    "RelationshipResolutionState",
    "RelationshipResourceIndex",
    "RelationshipSemantic",
    "ResolvedRelationshipEndpoint",
    "UnresolvedRelationship",
    "normalize_relationship",
    "normalize_relationships",
]
