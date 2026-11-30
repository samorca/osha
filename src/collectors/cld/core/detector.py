"""
Cloud environment detection for the OSHA cloud collector.

This module coordinates provider detection without embedding provider SDK
logic in the core package.

Provider-specific modules register detection probes. Each probe performs
safe checks and returns evidence describing what it detected.

The detector then:

- executes probes concurrently
- isolates failures between probes
- applies per-probe timeouts
- validates detection results
- ranks candidates by confidence
- combines evidence for matching candidates
- detects ambiguous environments
- exposes diagnostics
- allows an explicitly configured provider to take precedence

Actual provider-specific checks belong under:

    src/collectors/cld/providers/

Examples:

    providers/aws/
    providers/azure/
    providers/gcp/
    providers/ibm/
    providers/openstack/
    providers/generic/

The detector itself does not require provider SDK packages.
"""

from __future__ import annotations

import asyncio
import logging
from abc import ABC, abstractmethod
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from .interfaces import CancellationToken
from .models import (
    CloudEnvironment,
    CloudProvider,
)


logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class DetectionError(RuntimeError):
    """Base exception for cloud detection failures."""


class NoCloudDetectedError(DetectionError):
    """Raised when no cloud environment can be identified."""


class AmbiguousCloudError(DetectionError):
    """
    Raised when multiple candidates have insufficient separation to choose
    one environment safely.
    """


class DuplicateProbeError(DetectionError):
    """Raised when two probes use the same probe name."""


# ---------------------------------------------------------------------------
# Detection source
# ---------------------------------------------------------------------------

class DetectionSource(StrEnum):
    """
    Source from which cloud identity evidence was obtained.

    Provider probes can combine several evidence sources.
    """

    EXPLICIT_CONFIGURATION = "explicit_configuration"

    ENVIRONMENT = "environment"

    INSTANCE_METADATA = "instance_metadata"

    API_ENDPOINT = "api_endpoint"

    CREDENTIAL_CHAIN = "credential_chain"

    LOCAL_CONFIGURATION = "local_configuration"

    DNS = "dns"

    SERVICE_ACCOUNT = "service_account"

    PLATFORM_SIGNATURE = "platform_signature"

    OTHER = "other"


# ---------------------------------------------------------------------------
# Detection outcome
# ---------------------------------------------------------------------------

class ProbeStatus(StrEnum):
    """Outcome of executing one detection probe."""

    MATCH = "match"

    NO_MATCH = "no_match"

    TIMEOUT = "timeout"

    ERROR = "error"

    CANCELLED = "cancelled"


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _require_text(
    name: str,
    value: str,
) -> str:
    """Validate required text."""

    value = value.strip()

    if not value:
        raise ValueError(
            f"{name} must not be empty"
        )

    return value


def _validate_confidence(
    confidence: float,
) -> float:
    """Validate a confidence score."""

    if not 0.0 <= confidence <= 1.0:
        raise ValueError(
            "confidence must be between "
            "0.0 and 1.0"
        )

    return confidence


def _freeze_mapping(
    values: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    """Return an immutable shallow copy."""

    if not values:
        return MappingProxyType({})

    return MappingProxyType(
        dict(values)
    )


# ---------------------------------------------------------------------------
# Detection evidence
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DetectionEvidence:
    """
    One piece of evidence supporting a cloud detection result.

    Evidence should describe *why* a provider was detected without containing
    credentials or secret values.
    """

    source: DetectionSource

    description: str

    confidence: float

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "description",
            _require_text(
                "description",
                self.description,
            ),
        )

        _validate_confidence(
            self.confidence
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )


# ---------------------------------------------------------------------------
# Candidate
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DetectionCandidate:
    """
    Candidate cloud environment produced by a provider detection probe.
    """

    provider: CloudProvider

    platform: str

    account_id: str | None = None

    display_name: str | None = None

    organization_id: str | None = None

    project_id: str | None = None

    region: str | None = None

    availability_zone: str | None = None

    endpoint: str | None = None

    confidence: float = 0.0

    evidence: tuple[DetectionEvidence, ...] = ()

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "platform",
            _require_text(
                "platform",
                self.platform,
            ),
        )

        _validate_confidence(
            self.confidence
        )

        object.__setattr__(
            self,
            "evidence",
            tuple(self.evidence),
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

    @property
    def identity_key(
        self,
    ) -> tuple[
        CloudProvider,
        str,
        str | None,
        str | None,
        str | None,
    ]:
        """
        Return an identity key used to combine compatible candidates.
        """

        return (
            self.provider,
            self.platform,
            self.account_id,
            self.project_id,
            self.region,
        )


# ---------------------------------------------------------------------------
# Probe diagnostic
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ProbeDiagnostic:
    """Diagnostic information about one probe execution."""

    probe: str

    provider: CloudProvider

    status: ProbeStatus

    duration_seconds: float

    candidate: DetectionCandidate | None = None

    error: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "probe",
            _require_text(
                "probe",
                self.probe,
            ),
        )

        if self.duration_seconds < 0:
            raise ValueError(
                "duration_seconds must not "
                "be negative"
            )


# ---------------------------------------------------------------------------
# Final detector result
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DetectionResult:
    """
    Result returned by CloudDetector.

    selected contains the winning candidate when detection succeeded.

    candidates contains all matching candidates ordered by confidence.

    diagnostics describes every probe execution.
    """

    selected: DetectionCandidate | None

    candidates: tuple[DetectionCandidate, ...] = ()

    diagnostics: tuple[ProbeDiagnostic, ...] = ()

    ambiguous: bool = False

    @property
    def detected(
        self,
    ) -> bool:
        """Return whether an environment was selected."""

        return self.selected is not None

    @property
    def provider(
        self,
    ) -> CloudProvider:
        """Return selected provider or UNKNOWN."""

        if self.selected is None:
            return CloudProvider.UNKNOWN

        return self.selected.provider


# ---------------------------------------------------------------------------
# Detection context
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DetectionContext:
    """
    Runtime settings provided to detection probes.

    explicit_provider can be used when deployment configuration already knows
    the expected provider.

    hints may contain non-secret information supplied by runtime
    configuration.
    """

    explicit_provider: CloudProvider | None = None

    explicit_platform: str | None = None

    explicit_account_id: str | None = None

    explicit_region: str | None = None

    hints: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if self.explicit_platform is not None:
            object.__setattr__(
                self,
                "explicit_platform",
                _require_text(
                    "explicit_platform",
                    self.explicit_platform,
                ),
            )

        object.__setattr__(
            self,
            "hints",
            _freeze_mapping(
                self.hints
            ),
        )


# ---------------------------------------------------------------------------
# Detection probe interface
# ---------------------------------------------------------------------------

class DetectionProbe(ABC):
    """
    Provider-specific environment detection probe.

    Detection probes should:

    - avoid mutating infrastructure
    - use bounded operations
    - avoid returning credentials
    - return None when the provider does not match
    - return DetectionCandidate when evidence supports a match
    """

    @property
    @abstractmethod
    def name(
        self,
    ) -> str:
        """Unique probe name."""

        raise NotImplementedError

    @property
    @abstractmethod
    def provider(
        self,
    ) -> CloudProvider:
        """Provider detected by this probe."""

        raise NotImplementedError

    @property
    def priority(
        self,
    ) -> int:
        """
        Probe priority.

        Higher numbers execute earlier when deterministic ordering is useful.
        Probes are still normally executed concurrently.
        """

        return 100

    @abstractmethod
    async def detect(
        self,
        context: DetectionContext,
        cancellation: CancellationToken,
    ) -> DetectionCandidate | None:
        """
        Inspect the environment and return a candidate or None.
        """

        raise NotImplementedError


# ---------------------------------------------------------------------------
# Explicit configuration probe
# ---------------------------------------------------------------------------

class ExplicitConfigurationProbe(
    DetectionProbe
):
    """
    Detection probe for explicitly configured cloud identity.

    Explicit configuration receives high confidence because an operator or
    deployment system has intentionally provided the provider identity.
    """

    @property
    def name(
        self,
    ) -> str:
        return "explicit-configuration"

    @property
    def provider(
        self,
    ) -> CloudProvider:
        """
        This probe is provider-neutral.

        UNKNOWN is returned here because the actual provider comes from the
        DetectionContext.
        """

        return CloudProvider.UNKNOWN

    @property
    def priority(
        self,
    ) -> int:
        return 1000

    async def detect(
        self,
        context: DetectionContext,
        cancellation: CancellationToken,
    ) -> DetectionCandidate | None:
        cancellation.raise_if_cancelled()

        provider = context.explicit_provider

        if (
            provider is None
            or provider == CloudProvider.UNKNOWN
        ):
            return None

        platform = (
            context.explicit_platform
            or provider.value
        )

        evidence = DetectionEvidence(
            source=(
                DetectionSource.EXPLICIT_CONFIGURATION
            ),
            description=(
                "cloud provider supplied by "
                "OSHA runtime configuration"
            ),
            confidence=1.0,
        )

        return DetectionCandidate(
            provider=provider,
            platform=platform,
            account_id=(
                context.explicit_account_id
            ),
            region=(
                context.explicit_region
            ),
            confidence=1.0,
            evidence=(evidence,),
        )


# ---------------------------------------------------------------------------
# Cloud detector
# ---------------------------------------------------------------------------

class CloudDetector:
    """
    Coordinates cloud detection probes.

    The detector itself does not depend on provider SDKs. Provider modules
    register DetectionProbe implementations.
    """

    __slots__ = (
        "_probes",
        "_timeout_seconds",
        "_minimum_confidence",
        "_ambiguity_margin",
        "_strict_ambiguity",
    )

    def __init__(
        self,
        probes: Iterable[DetectionProbe] | None = None,
        *,
        timeout_seconds: float = 3.0,
        minimum_confidence: float = 0.50,
        ambiguity_margin: float = 0.05,
        strict_ambiguity: bool = True,
        include_explicit_probe: bool = True,
    ) -> None:
        if timeout_seconds <= 0:
            raise ValueError(
                "timeout_seconds must be "
                "greater than zero"
            )

        _validate_confidence(
            minimum_confidence
        )

        if not 0.0 <= ambiguity_margin <= 1.0:
            raise ValueError(
                "ambiguity_margin must be "
                "between 0.0 and 1.0"
            )

        self._timeout_seconds = (
            timeout_seconds
        )

        self._minimum_confidence = (
            minimum_confidence
        )

        self._ambiguity_margin = (
            ambiguity_margin
        )

        self._strict_ambiguity = (
            strict_ambiguity
        )

        self._probes: dict[
            str,
            DetectionProbe,
        ] = {}

        if include_explicit_probe:
            self.register(
                ExplicitConfigurationProbe()
            )

        for probe in probes or ():
            self.register(
                probe
            )

    @property
    def probes(
        self,
    ) -> tuple[DetectionProbe, ...]:
        """Return registered probes in priority order."""

        return tuple(
            sorted(
                self._probes.values(),
                key=lambda item: (
                    -item.priority,
                    item.name,
                ),
            )
        )

    def register(
        self,
        probe: DetectionProbe,
    ) -> None:
        """Register one detection probe."""

        name = _require_text(
            "probe.name",
            probe.name,
        )

        if name in self._probes:
            raise DuplicateProbeError(
                f"detection probe already "
                f"registered: {name}"
            )

        self._probes[name] = probe

    def unregister(
        self,
        name: str,
    ) -> DetectionProbe | None:
        """Remove a previously registered probe."""

        return self._probes.pop(
            name,
            None,
        )

    async def detect(
        self,
        *,
        context: DetectionContext | None = None,
        cancellation: CancellationToken | None = None,
    ) -> DetectionResult:
        """
        Execute all applicable probes and select the strongest candidate.
        """

        context = (
            context
            or DetectionContext()
        )

        cancellation = (
            cancellation
            or CancellationToken()
        )

        cancellation.raise_if_cancelled()

        probes = self._applicable_probes(
            context
        )

        if not probes:
            return DetectionResult(
                selected=None,
            )

        tasks = [
            asyncio.create_task(
                self._run_probe(
                    probe,
                    context,
                    cancellation,
                ),
                name=(
                    f"osha-cld-detect:"
                    f"{probe.name}"
                ),
            )
            for probe in probes
        ]

        try:
            diagnostics = await asyncio.gather(
                *tasks
            )

        except asyncio.CancelledError:
            for task in tasks:
                task.cancel()

            await asyncio.gather(
                *tasks,
                return_exceptions=True,
            )

            raise

        cancellation.raise_if_cancelled()

        candidates = [
            diagnostic.candidate
            for diagnostic in diagnostics
            if (
                diagnostic.status
                == ProbeStatus.MATCH
                and diagnostic.candidate
                is not None
            )
        ]

        merged = self._merge_candidates(
            candidates
        )

        ranked = tuple(
            sorted(
                (
                    candidate
                    for candidate in merged
                    if candidate.confidence
                    >= self._minimum_confidence
                ),
                key=self._candidate_sort_key,
                reverse=True,
            )
        )

        if not ranked:
            return DetectionResult(
                selected=None,
                candidates=(),
                diagnostics=tuple(
                    diagnostics
                ),
            )

        selected = ranked[0]

        ambiguous = self._is_ambiguous(
            ranked
        )

        if (
            ambiguous
            and self._strict_ambiguity
        ):
            selected = None

        return DetectionResult(
            selected=selected,
            candidates=ranked,
            diagnostics=tuple(
                diagnostics
            ),
            ambiguous=ambiguous,
        )

    async def require_environment(
        self,
        *,
        context: DetectionContext | None = None,
        cancellation: CancellationToken | None = None,
    ) -> CloudEnvironment:
        """
        Detect and return a canonical CloudEnvironment.

        Raises a descriptive exception when detection fails or is ambiguous.
        """

        result = await self.detect(
            context=context,
            cancellation=cancellation,
        )

        if result.ambiguous:
            providers = ", ".join(
                (
                    f"{candidate.provider.value}"
                    f"({candidate.confidence:.3f})"
                )
                for candidate
                in result.candidates[:3]
            )

            raise AmbiguousCloudError(
                "cloud environment detection "
                f"is ambiguous: {providers}"
            )

        candidate = result.selected

        if candidate is None:
            raise NoCloudDetectedError(
                "no cloud environment matched "
                "the configured confidence threshold"
            )

        return self._to_environment(
            candidate
        )

    def _applicable_probes(
        self,
        context: DetectionContext,
    ) -> tuple[DetectionProbe, ...]:
        """
        Filter probes based on explicit provider configuration.

        The explicit configuration probe always remains applicable.
        """

        provider = (
            context.explicit_provider
        )

        probes: list[
            DetectionProbe
        ] = []

        for probe in self.probes:
            if isinstance(
                probe,
                ExplicitConfigurationProbe,
            ):
                probes.append(
                    probe
                )

                continue

            if (
                provider is None
                or provider
                == CloudProvider.UNKNOWN
                or probe.provider == provider
            ):
                probes.append(
                    probe
                )

        return tuple(
            probes
        )

    async def _run_probe(
        self,
        probe: DetectionProbe,
        context: DetectionContext,
        cancellation: CancellationToken,
    ) -> ProbeDiagnostic:
        """Execute one probe with isolation and timeout."""

        loop = asyncio.get_running_loop()

        started = loop.time()

        try:
            cancellation.raise_if_cancelled()

            candidate = await asyncio.wait_for(
                probe.detect(
                    context,
                    cancellation,
                ),
                timeout=self._timeout_seconds,
            )

            duration = (
                loop.time()
                - started
            )

            if candidate is None:
                return ProbeDiagnostic(
                    probe=probe.name,
                    provider=probe.provider,
                    status=(
                        ProbeStatus.NO_MATCH
                    ),
                    duration_seconds=duration,
                )

            self._validate_candidate(
                probe,
                candidate,
            )

            return ProbeDiagnostic(
                probe=probe.name,
                provider=(
                    candidate.provider
                ),
                status=ProbeStatus.MATCH,
                duration_seconds=duration,
                candidate=candidate,
            )

        except TimeoutError:
            duration = (
                loop.time()
                - started
            )

            logger.warning(
                "cloud detection probe timed out: %s",
                probe.name,
            )

            return ProbeDiagnostic(
                probe=probe.name,
                provider=probe.provider,
                status=ProbeStatus.TIMEOUT,
                duration_seconds=duration,
                error=(
                    "probe exceeded detection "
                    "timeout"
                ),
            )

        except asyncio.CancelledError:
            raise

        except Exception as exc:
            duration = (
                loop.time()
                - started
            )

            logger.warning(
                "cloud detection probe failed: %s: %s",
                probe.name,
                exc,
                exc_info=True,
            )

            return ProbeDiagnostic(
                probe=probe.name,
                provider=probe.provider,
                status=ProbeStatus.ERROR,
                duration_seconds=duration,
                error=(
                    f"{type(exc).__name__}: "
                    f"{exc}"
                ),
            )

    @staticmethod
    def _validate_candidate(
        probe: DetectionProbe,
        candidate: DetectionCandidate,
    ) -> None:
        """Validate provider consistency for a probe result."""

        if (
            isinstance(
                probe,
                ExplicitConfigurationProbe,
            )
        ):
            return

        if (
            probe.provider
            != CloudProvider.UNKNOWN
            and candidate.provider
            != probe.provider
        ):
            raise DetectionError(
                f"probe {probe.name!r} declared "
                f"provider {probe.provider.value!r} "
                "but returned "
                f"{candidate.provider.value!r}"
            )

    @staticmethod
    def _candidate_sort_key(
        candidate: DetectionCandidate,
    ) -> tuple[
        float,
        int,
        str,
        str,
    ]:
        """
        Deterministic ranking key.

        Confidence is dominant. Evidence count then helps distinguish two
        candidates with equal confidence.
        """

        return (
            candidate.confidence,
            len(candidate.evidence),
            candidate.provider.value,
            candidate.platform,
        )

    def _merge_candidates(
        self,
        candidates: Sequence[DetectionCandidate],
    ) -> tuple[DetectionCandidate, ...]:
        """
        Merge multiple compatible observations of the same environment.

        Confidence is not added together. The strongest probe confidence is
        retained so several weak probes cannot artificially manufacture a
        high-confidence result.
        """

        groups: dict[
            tuple[
                CloudProvider,
                str,
                str | None,
                str | None,
                str | None,
            ],
            list[DetectionCandidate],
        ] = {}

        for candidate in candidates:
            groups.setdefault(
                candidate.identity_key,
                [],
            ).append(
                candidate
            )

        merged: list[
            DetectionCandidate
        ] = []

        for group in groups.values():
            strongest = max(
                group,
                key=self._candidate_sort_key,
            )

            evidence = self._merge_evidence(
                group
            )

            metadata: dict[
                str,
                Any,
            ] = {}

            for candidate in group:
                metadata.update(
                    candidate.metadata
                )

            merged.append(
                DetectionCandidate(
                    provider=strongest.provider,
                    platform=strongest.platform,
                    account_id=(
                        strongest.account_id
                    ),
                    display_name=self._first_value(
                        group,
                        "display_name",
                    ),
                    organization_id=self._first_value(
                        group,
                        "organization_id",
                    ),
                    project_id=(
                        strongest.project_id
                    ),
                    region=(
                        strongest.region
                    ),
                    availability_zone=self._first_value(
                        group,
                        "availability_zone",
                    ),
                    endpoint=self._first_value(
                        group,
                        "endpoint",
                    ),
                    confidence=max(
                        item.confidence
                        for item in group
                    ),
                    evidence=evidence,
                    metadata=metadata,
                )
            )

        return tuple(
            merged
        )

    @staticmethod
    def _first_value(
        candidates: Sequence[DetectionCandidate],
        attribute: str,
    ) -> Any:
        """Return first non-empty candidate attribute."""

        for candidate in sorted(
            candidates,
            key=lambda item: (
                item.confidence
            ),
            reverse=True,
        ):
            value = getattr(
                candidate,
                attribute,
            )

            if value is not None:
                return value

        return None

    @staticmethod
    def _merge_evidence(
        candidates: Sequence[DetectionCandidate],
    ) -> tuple[DetectionEvidence, ...]:
        """Combine unique evidence."""

        collected: list[
            DetectionEvidence
        ] = []

        seen: set[
            tuple[str, str]
        ] = set()

        for candidate in candidates:
            for evidence in candidate.evidence:
                key = (
                    evidence.source.value,
                    evidence.description,
                )

                if key in seen:
                    continue

                seen.add(
                    key
                )

                collected.append(
                    evidence
                )

        return tuple(
            sorted(
                collected,
                key=lambda item: (
                    item.confidence
                ),
                reverse=True,
            )
        )

    def _is_ambiguous(
        self,
        candidates: Sequence[DetectionCandidate],
    ) -> bool:
        """
        Determine whether the two strongest different providers are too close
        to select safely.
        """

        if len(candidates) < 2:
            return False

        strongest = candidates[0]

        for alternative in candidates[1:]:
            if (
                alternative.provider
                == strongest.provider
            ):
                continue

            difference = (
                strongest.confidence
                - alternative.confidence
            )

            return (
                difference
                <= self._ambiguity_margin
            )

        return False

    @staticmethod
    def _to_environment(
        candidate: DetectionCandidate,
    ) -> CloudEnvironment:
        """Convert a candidate into the canonical environment model."""

        account_id = (
            candidate.account_id
            or candidate.project_id
            or "unknown"
        )

        evidence = tuple(
            (
                f"{item.source.value}: "
                f"{item.description}"
            )
            for item in candidate.evidence
        )

        return CloudEnvironment(
            provider=candidate.provider,
            platform=candidate.platform,
            account_id=account_id,
            display_name=(
                candidate.display_name
            ),
            organization_id=(
                candidate.organization_id
            ),
            project_id=(
                candidate.project_id
            ),
            region=candidate.region,
            availability_zone=(
                candidate.availability_zone
            ),
            endpoint=candidate.endpoint,
            confidence=(
                candidate.confidence
            ),
            evidence=evidence,
            attributes={
                key: value
                for key, value
                in candidate.metadata.items()
                if isinstance(
                    value,
                    (
                        str,
                        int,
                        float,
                        bool,
                        type(None),
                        list,
                        tuple,
                    ),
                )
            },
        )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "AmbiguousCloudError",
    "CloudDetector",
    "DetectionCandidate",
    "DetectionContext",
    "DetectionError",
    "DetectionEvidence",
    "DetectionProbe",
    "DetectionResult",
    "DetectionSource",
    "DuplicateProbeError",
    "ExplicitConfigurationProbe",
    "NoCloudDetectedError",
    "ProbeDiagnostic",
    "ProbeStatus",
]
