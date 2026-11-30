"""
Compute inventory models and normalization for the OSHA cloud collector.

This module defines provider-neutral compute inventory structures for:

- virtual machines
- cloud compute instances
- bare-metal instances
- instance sizing
- CPU allocation
- memory allocation
- GPU allocation
- operating system information
- image information
- placement information
- network attachments
- storage attachments
- lifecycle information
- compute metadata

Provider-specific collectors should translate native provider objects into
ComputeInstance records and canonical CloudResource records.

Provider SDK objects must never escape into this module.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ..core.errors import (
    CloudNormalizationError,
    CloudErrorContext,
)
from ..core.models import (
    Attributes,
    CloudProvider,
    CloudResource,
    HealthStatus,
    OperationalState,
    ResourceKind,
    ResourceRef,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def utc_now() -> datetime:
    """Return timezone-aware UTC time."""

    return datetime.now(timezone.utc)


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


def _as_utc(
    name: str,
    value: datetime,
) -> datetime:
    """Normalize timezone-aware datetime to UTC."""

    if (
        value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError(
            f"{name} must be timezone-aware"
        )

    return value.astimezone(
        timezone.utc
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


def _freeze_attributes(
    values: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    """Return immutable attributes."""

    if not values:
        return MappingProxyType({})

    return MappingProxyType(
        {
            str(key): value
            for key, value
            in values.items()
        }
    )


# ---------------------------------------------------------------------------
# Compute virtualization
# ---------------------------------------------------------------------------

class VirtualizationType(StrEnum):
    """Compute virtualization model."""

    VIRTUAL_MACHINE = "virtual_machine"

    BARE_METAL = "bare_metal"

    CONTAINER_HOST = "container_host"

    MICROVM = "microvm"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# CPU architecture
# ---------------------------------------------------------------------------

class CPUArchitecture(StrEnum):
    """Normalized compute architecture."""

    X86_64 = "x86_64"

    X86 = "x86"

    ARM64 = "arm64"

    ARM = "arm"

    PPC64LE = "ppc64le"

    S390X = "s390x"

    RISCV64 = "riscv64"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# CPU information
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CPUInfo:
    """CPU allocation and architecture information."""

    vcpus: int

    architecture: CPUArchitecture = (
        CPUArchitecture.UNKNOWN
    )

    sockets: int | None = None

    cores_per_socket: int | None = None

    threads_per_core: int | None = None

    model: str | None = None

    vendor: str | None = None

    frequency_mhz: float | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if self.vcpus <= 0:
            raise ValueError(
                "vcpus must be greater than zero"
            )

        for name in (
            "sockets",
            "cores_per_socket",
            "threads_per_core",
        ):
            value = getattr(
                self,
                name,
            )

            if (
                value is not None
                and value <= 0
            ):
                raise ValueError(
                    f"{name} must be greater "
                    "than zero"
                )

        if (
            self.frequency_mhz is not None
            and self.frequency_mhz <= 0
        ):
            raise ValueError(
                "frequency_mhz must be greater "
                "than zero"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Memory information
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class MemoryInfo:
    """Allocated compute memory."""

    total_bytes: int

    hugepages_enabled: bool | None = None

    numa_nodes: int | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if self.total_bytes <= 0:
            raise ValueError(
                "total_bytes must be greater "
                "than zero"
            )

        if (
            self.numa_nodes is not None
            and self.numa_nodes <= 0
        ):
            raise ValueError(
                "numa_nodes must be greater "
                "than zero"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )

    @property
    def gib(
        self,
    ) -> float:
        """Return memory allocation in GiB."""

        return (
            self.total_bytes
            / (1024 ** 3)
        )


# ---------------------------------------------------------------------------
# GPU information
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class GPUInfo:
    """GPU attachment/allocation information."""

    count: int

    model: str | None = None

    vendor: str | None = None

    memory_bytes: int | None = None

    partition_type: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if self.count <= 0:
            raise ValueError(
                "GPU count must be greater "
                "than zero"
            )

        if (
            self.memory_bytes is not None
            and self.memory_bytes <= 0
        ):
            raise ValueError(
                "GPU memory_bytes must be "
                "greater than zero"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# OS information
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class OperatingSystemInfo:
    """Operating system metadata visible to the cloud platform."""

    family: str | None = None

    name: str | None = None

    version: str | None = None

    distribution: str | None = None

    kernel: str | None = None

    architecture: CPUArchitecture = (
        CPUArchitecture.UNKNOWN
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Image information
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ImageInfo:
    """Image/template used to create the compute instance."""

    image_id: str | None = None

    name: str | None = None

    version: str | None = None

    family: str | None = None

    architecture: CPUArchitecture = (
        CPUArchitecture.UNKNOWN
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Instance sizing
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class InstanceSize:
    """
    Provider flavor, machine type, instance type, or equivalent.
    """

    name: str

    provider_id: str | None = None

    cpu: CPUInfo

    memory: MemoryInfo

    gpu: GPUInfo | None = None

    ephemeral_storage_bytes: int | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "name",
            _require_text(
                "name",
                self.name,
            ),
        )

        if (
            self.ephemeral_storage_bytes
            is not None
            and self.ephemeral_storage_bytes < 0
        ):
            raise ValueError(
                "ephemeral_storage_bytes must "
                "not be negative"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Network attachment
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ComputeNetworkAttachment:
    """Network interface attached to a compute instance."""

    interface_id: str

    network_id: str | None = None

    subnet_id: str | None = None

    mac_address: str | None = None

    private_ips: tuple[str, ...] = ()

    public_ips: tuple[str, ...] = ()

    primary: bool = False

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "interface_id",
            _require_text(
                "interface_id",
                self.interface_id,
            ),
        )

        object.__setattr__(
            self,
            "private_ips",
            tuple(
                self.private_ips
            ),
        )

        object.__setattr__(
            self,
            "public_ips",
            tuple(
                self.public_ips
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
# Storage attachment
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ComputeStorageAttachment:
    """Storage volume attached to a compute instance."""

    volume_id: str

    device: str | None = None

    boot: bool = False

    read_only: bool = False

    size_bytes: int | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "volume_id",
            _require_text(
                "volume_id",
                self.volume_id,
            ),
        )

        if (
            self.size_bytes is not None
            and self.size_bytes < 0
        ):
            raise ValueError(
                "size_bytes must not be negative"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Placement
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ComputePlacement:
    """Physical/logical placement information."""

    region: str | None = None

    availability_zone: str | None = None

    host: str | None = None

    host_group: str | None = None

    placement_group: str | None = None

    rack: str | None = None

    fault_domain: str | None = None

    dedicated_host: bool | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Compute instance
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ComputeInstance:
    """
    Detailed provider-neutral compute observation.
    """

    resource: CloudResource

    virtualization: VirtualizationType

    size: InstanceSize | None = None

    operating_system: (
        OperatingSystemInfo
        | None
    ) = None

    image: ImageInfo | None = None

    placement: ComputePlacement = field(
        default_factory=ComputePlacement
    )

    network_attachments: tuple[
        ComputeNetworkAttachment,
        ...
    ] = ()

    storage_attachments: tuple[
        ComputeStorageAttachment,
        ...
    ] = ()

    hostname: str | None = None

    launched_at: datetime | None = None

    terminated_at: datetime | None = None

    spot: bool | None = None

    preemptible: bool | None = None

    monitoring_enabled: bool | None = None

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if self.resource.kind not in {
            ResourceKind.COMPUTE_INSTANCE,
            ResourceKind.BARE_METAL,
        }:
            raise ValueError(
                "ComputeInstance resource kind "
                "must be compute.instance or "
                "compute.bare_metal"
            )

        object.__setattr__(
            self,
            "network_attachments",
            tuple(
                self.network_attachments
            ),
        )

        object.__setattr__(
            self,
            "storage_attachments",
            tuple(
                self.storage_attachments
            ),
        )

        if self.launched_at is not None:
            object.__setattr__(
                self,
                "launched_at",
                _as_utc(
                    "launched_at",
                    self.launched_at,
                ),
            )

        if self.terminated_at is not None:
            object.__setattr__(
                self,
                "terminated_at",
                _as_utc(
                    "terminated_at",
                    self.terminated_at,
                ),
            )

        if (
            self.launched_at is not None
            and self.terminated_at is not None
            and self.terminated_at
            < self.launched_at
        ):
            raise ValueError(
                "terminated_at must not be "
                "earlier than launched_at"
            )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

    @property
    def ref(
        self,
    ) -> ResourceRef:
        """Return lightweight resource reference."""

        return self.resource.ref

    @property
    def vcpus(
        self,
    ) -> int | None:
        """Return allocated vCPU count."""

        if self.size is None:
            return None

        return self.size.cpu.vcpus

    @property
    def memory_bytes(
        self,
    ) -> int | None:
        """Return allocated memory."""

        if self.size is None:
            return None

        return self.size.memory.total_bytes

    @property
    def gpu_count(
        self,
    ) -> int:
        """Return allocated GPU count."""

        if (
            self.size is None
            or self.size.gpu is None
        ):
            return 0

        return self.size.gpu.count

    @property
    def private_ips(
        self,
    ) -> tuple[str, ...]:
        """Return all private IP addresses."""

        return tuple(
            dict.fromkeys(
                ip
                for attachment
                in self.network_attachments
                for ip
                in attachment.private_ips
            )
        )

    @property
    def public_ips(
        self,
    ) -> tuple[str, ...]:
        """Return all public IP addresses."""

        return tuple(
            dict.fromkeys(
                ip
                for attachment
                in self.network_attachments
                for ip
                in attachment.public_ips
            )
        )

    @property
    def volume_ids(
        self,
    ) -> tuple[str, ...]:
        """Return attached storage volume IDs."""

        return tuple(
            attachment.volume_id
            for attachment
            in self.storage_attachments
        )

    @property
    def running(
        self,
    ) -> bool:
        """Return whether instance appears operationally running."""

        return self.resource.state in {
            OperationalState.RUNNING,
            OperationalState.ACTIVE,
        }

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return dashboard/API-friendly compute summary."""

        return {
            "resource_id": (
                self.resource.resource_id
            ),
            "native_id": (
                self.resource.native_id
            ),
            "name": (
                self.resource.name
            ),
            "provider": (
                self.resource.provider.value
            ),
            "platform": (
                self.resource.platform
            ),
            "account_id": (
                self.resource.account_id
            ),
            "region": (
                self.resource.region
            ),
            "availability_zone": (
                self.resource.availability_zone
            ),
            "state": (
                self.resource.state.value
            ),
            "health": (
                self.resource.health.value
            ),
            "virtualization": (
                self.virtualization.value
            ),
            "instance_size": (
                self.size.name
                if self.size
                else None
            ),
            "vcpus": (
                self.vcpus
            ),
            "memory_bytes": (
                self.memory_bytes
            ),
            "gpu_count": (
                self.gpu_count
            ),
            "hostname": (
                self.hostname
            ),
            "private_ips": list(
                self.private_ips
            ),
            "public_ips": list(
                self.public_ips
            ),
            "network_interfaces": (
                len(
                    self.network_attachments
                )
            ),
            "attached_volumes": (
                len(
                    self.storage_attachments
                )
            ),
            "image": (
                self.image.name
                if self.image
                else None
            ),
            "os": (
                self.operating_system.name
                if self.operating_system
                else None
            ),
            "os_version": (
                self.operating_system.version
                if self.operating_system
                else None
            ),
            "host": (
                self.placement.host
            ),
            "launched_at": (
                self.launched_at.isoformat()
                if self.launched_at
                else None
            ),
        }


# ---------------------------------------------------------------------------
# Compute inventory snapshot
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ComputeInventory:
    """Immutable detailed compute inventory."""

    instances: tuple[
        ComputeInstance,
        ...
    ]

    collected_at: datetime = field(
        default_factory=utc_now
    )

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "instances",
            tuple(
                self.instances
            ),
        )

        object.__setattr__(
            self,
            "collected_at",
            _as_utc(
                "collected_at",
                self.collected_at,
            ),
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

        seen: set[str] = set()

        for instance in self.instances:
            resource_id = (
                instance.resource.resource_id
            )

            if resource_id in seen:
                raise ValueError(
                    "duplicate compute resource: "
                    f"{resource_id}"
                )

            seen.add(
                resource_id
            )

    def __len__(
        self,
    ) -> int:
        return len(
            self.instances
        )

    def __bool__(
        self,
    ) -> bool:
        return bool(
            self.instances
        )

    # ------------------------------------------------------------------
    # Lookup
    # ------------------------------------------------------------------

    def get(
        self,
        resource_id: str,
    ) -> ComputeInstance | None:
        """Lookup an instance by canonical resource ID."""

        for instance in self.instances:
            if (
                instance.resource.resource_id
                == resource_id
            ):
                return instance

        return None

    def native(
        self,
        native_id: str,
    ) -> tuple[
        ComputeInstance,
        ...
    ]:
        """Lookup instances by provider-native resource ID."""

        return tuple(
            instance
            for instance
            in self.instances
            if (
                instance.resource.native_id
                == native_id
            )
        )

    # ------------------------------------------------------------------
    # Filtering
    # ------------------------------------------------------------------

    def by_region(
        self,
        region: str,
    ) -> tuple[
        ComputeInstance,
        ...
    ]:
        """Return instances in a region."""

        return tuple(
            instance
            for instance
            in self.instances
            if (
                instance.resource.region
                == region
            )
        )

    def by_zone(
        self,
        availability_zone: str,
    ) -> tuple[
        ComputeInstance,
        ...
    ]:
        """Return instances in an availability zone."""

        return tuple(
            instance
            for instance
            in self.instances
            if (
                instance.resource.availability_zone
                == availability_zone
            )
        )

    def by_health(
        self,
        health: HealthStatus,
    ) -> tuple[
        ComputeInstance,
        ...
    ]:
        """Return instances matching health state."""

        return tuple(
            instance
            for instance
            in self.instances
            if (
                instance.resource.health
                == health
            )
        )

    def by_state(
        self,
        state: OperationalState,
    ) -> tuple[
        ComputeInstance,
        ...
    ]:
        """Return instances matching lifecycle state."""

        return tuple(
            instance
            for instance
            in self.instances
            if (
                instance.resource.state
                == state
            )
        )

    # ------------------------------------------------------------------
    # Capacity summary
    # ------------------------------------------------------------------

    @property
    def total_vcpus(
        self,
    ) -> int:
        """Return total known vCPU allocation."""

        return sum(
            instance.vcpus or 0
            for instance
            in self.instances
        )

    @property
    def total_memory_bytes(
        self,
    ) -> int:
        """Return total known memory allocation."""

        return sum(
            instance.memory_bytes or 0
            for instance
            in self.instances
        )

    @property
    def total_gpus(
        self,
    ) -> int:
        """Return total known GPU allocation."""

        return sum(
            instance.gpu_count
            for instance
            in self.instances
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """
        Return aggregate compute information suitable for APIs/charts.
        """

        by_state = Counter(
            instance.resource.state.value
            for instance
            in self.instances
        )

        by_health = Counter(
            instance.resource.health.value
            for instance
            in self.instances
        )

        by_region = Counter(
            instance.resource.region
            or "unknown"
            for instance
            in self.instances
        )

        by_zone = Counter(
            instance.resource.availability_zone
            or "unknown"
            for instance
            in self.instances
        )

        by_virtualization = Counter(
            instance.virtualization.value
            for instance
            in self.instances
        )

        by_size = Counter(
            (
                instance.size.name
                if instance.size
                else "unknown"
            )
            for instance
            in self.instances
        )

        return {
            "instance_count": (
                len(
                    self.instances
                )
            ),
            "running_count": sum(
                1
                for instance
                in self.instances
                if instance.running
            ),
            "total_vcpus": (
                self.total_vcpus
            ),
            "total_memory_bytes": (
                self.total_memory_bytes
            ),
            "total_gpus": (
                self.total_gpus
            ),
            "by_state": dict(
                sorted(
                    by_state.items()
                )
            ),
            "by_health": dict(
                sorted(
                    by_health.items()
                )
            ),
            "by_region": dict(
                sorted(
                    by_region.items()
                )
            ),
            "by_zone": dict(
                sorted(
                    by_zone.items()
                )
            ),
            "by_virtualization": dict(
                sorted(
                    by_virtualization.items()
                )
            ),
            "by_size": dict(
                sorted(
                    by_size.items()
                )
            ),
            "collected_at": (
                self.collected_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------

class ComputeInventoryBuilder:
    """
    Incremental builder for detailed compute inventory.

    Provider-specific compute implementations may use this after normalizing
    individual provider instances.
    """

    __slots__ = (
        "_instances",
        "_metadata",
    )

    def __init__(
        self,
        *,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        self._instances: dict[
            str,
            ComputeInstance,
        ] = {}

        self._metadata = dict(
            metadata
            or {}
        )

    def add(
        self,
        instance: ComputeInstance,
        *,
        replace: bool = False,
    ) -> ComputeInventoryBuilder:
        """Add a normalized compute instance."""

        resource_id = (
            instance.resource.resource_id
        )

        if (
            resource_id
            in self._instances
            and not replace
        ):
            raise ValueError(
                "compute instance already "
                f"registered: {resource_id}"
            )

        self._instances[
            resource_id
        ] = instance

        return self

    def extend(
        self,
        instances: Iterable[
            ComputeInstance
        ],
        *,
        replace: bool = False,
    ) -> ComputeInventoryBuilder:
        """Add multiple compute instances."""

        for instance in instances:
            self.add(
                instance,
                replace=replace,
            )

        return self

    def build(
        self,
    ) -> ComputeInventory:
        """Build immutable compute inventory."""

        return ComputeInventory(
            instances=tuple(
                sorted(
                    self._instances.values(),
                    key=lambda instance: (
                        instance.resource.region
                        or "",
                        instance.resource.availability_zone
                        or "",
                        instance.resource.name
                        or "",
                        instance.resource.resource_id,
                    ),
                )
            ),
            metadata=self._metadata,
        )


# ---------------------------------------------------------------------------
# Canonical resource creation
# ---------------------------------------------------------------------------

def make_compute_resource(
    *,
    resource_id: str,
    native_id: str,
    provider: CloudProvider,
    platform: str,
    account_id: str,
    name: str | None = None,
    region: str | None = None,
    availability_zone: str | None = None,
    bare_metal: bool = False,
    state: OperationalState = (
        OperationalState.UNKNOWN
    ),
    health: HealthStatus = (
        HealthStatus.UNKNOWN
    ),
    created_at: datetime | None = None,
    updated_at: datetime | None = None,
    tags: Attributes | None = None,
    labels: Attributes | None = None,
    attributes: Attributes | None = None,
    provider_data: Attributes | None = None,
) -> CloudResource:
    """
    Create a canonical CloudResource for a compute instance.

    Provider adapters may use this helper after converting provider-native
    fields into OSHA's normalized representation.
    """

    return CloudResource(
        resource_id=_require_text(
            "resource_id",
            resource_id,
        ),
        native_id=_require_text(
            "native_id",
            native_id,
        ),
        kind=(
            ResourceKind.BARE_METAL
            if bare_metal
            else ResourceKind.COMPUTE_INSTANCE
        ),
        provider=provider,
        platform=_require_text(
            "platform",
            platform,
        ),
        account_id=_require_text(
            "account_id",
            account_id,
        ),
        name=name,
        region=region,
        availability_zone=(
            availability_zone
        ),
        state=state,
        health=health,
        created_at=created_at,
        updated_at=updated_at,
        tags=tags or {},
        labels=labels or {},
        attributes=attributes or {},
        provider_data=(
            provider_data
            or {}
        ),
    )


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

def validate_compute_instance(
    instance: ComputeInstance,
) -> None:
    """
    Perform cross-field compute validation.

    This function raises CloudNormalizationError when a provider adapter has
    constructed an internally inconsistent compute observation.
    """

    resource = (
        instance.resource
    )

    context = CloudErrorContext(
        provider=resource.provider,
        account_id=(
            resource.account_id
        ),
        region=resource.region,
        resource_id=(
            resource.resource_id
        ),
        operation=(
            "validate_compute_instance"
        ),
    )

    if (
        instance.virtualization
        == VirtualizationType.BARE_METAL
        and resource.kind
        != ResourceKind.BARE_METAL
    ):
        raise CloudNormalizationError(
            "bare-metal compute observation "
            "must use compute.bare_metal "
            "resource kind",
            context=context,
        )

    if (
        resource.kind
        == ResourceKind.BARE_METAL
        and instance.virtualization
        not in {
            VirtualizationType.BARE_METAL,
            VirtualizationType.UNKNOWN,
        }
    ):
        raise CloudNormalizationError(
            "compute.bare_metal resource has "
            "incompatible virtualization type",
            context=context,
        )

    primary_interfaces = sum(
        1
        for attachment
        in instance.network_attachments
        if attachment.primary
    )

    if primary_interfaces > 1:
        raise CloudNormalizationError(
            "compute instance contains more "
            "than one primary network interface",
            context=context,
        )

    seen_interfaces: set[
        str
    ] = set()

    for attachment in (
        instance.network_attachments
    ):
        if (
            attachment.interface_id
            in seen_interfaces
        ):
            raise CloudNormalizationError(
                "duplicate network interface "
                f"{attachment.interface_id}",
                context=context,
            )

        seen_interfaces.add(
            attachment.interface_id
        )

    seen_volumes: set[
        str
    ] = set()

    for attachment in (
        instance.storage_attachments
    ):
        if (
            attachment.volume_id
            in seen_volumes
        ):
            raise CloudNormalizationError(
                "duplicate storage attachment "
                f"{attachment.volume_id}",
                context=context,
            )

        seen_volumes.add(
            attachment.volume_id
        )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "CPUArchitecture",
    "CPUInfo",
    "ComputeInstance",
    "ComputeInventory",
    "ComputeInventoryBuilder",
    "ComputeNetworkAttachment",
    "ComputePlacement",
    "ComputeStorageAttachment",
    "GPUInfo",
    "ImageInfo",
    "InstanceSize",
    "MemoryInfo",
    "OperatingSystemInfo",
    "VirtualizationType",
    "make_compute_resource",
    "validate_compute_instance",
]
