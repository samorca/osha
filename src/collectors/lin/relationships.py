"""
Linux cross-domain relationship and topology builder.

This module does not collect Linux system state directly.

Its responsibilities are:

- normalize resource identities emitted by domain collectors
- build reusable indexes over resources
- deduplicate resources
- deduplicate relationships
- repair lightweight references to richer canonical resources
- infer safe cross-domain relationships from already-collected evidence
- connect services to processes
- connect processes to users and groups
- connect processes to namespaces and cgroups
- connect processes to sockets
- connect containers to processes, namespaces, cgroups, networks, and mounts
- connect sockets to processes and remote endpoints
- connect filesystems to block devices and mounts
- connect kernel modules to dependency modules
- connect packages to kernel/runtime evidence where identity is explicit
- preserve provenance explaining why an inferred edge exists

Important design rule:

relationships.py must not create speculative topology.

An inferred relationship requires one or more stable join keys such as:

- PID
- UID / GID
- namespace type + inode
- cgroup normalized path
- block-device major:minor
- socket inode
- container ID
- image ID
- systemd PID
- filesystem UUID
- exact resource path

Names alone are generally not strong enough for cross-domain identity.
"""

from __future__ import annotations

import os
from collections import defaultdict
from collections.abc import (
    Iterable,
    Mapping,
    Sequence,
)
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from .schema import (
    LinuxRelationship,
    LinuxRelationshipType,
    LinuxResource,
    LinuxResourceKind,
    utc_now,
)


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxResourceIndexes:
    """Reusable indexes over collected Linux resources."""

    by_id: Mapping[
        str,
        LinuxResource
    ]

    by_kind: Mapping[
        LinuxResourceKind,
        tuple[
            LinuxResource,
            ...
        ],
    ]

    processes_by_pid: Mapping[
        int,
        LinuxResource
    ]

    users_by_uid: Mapping[
        int,
        LinuxResource
    ]

    groups_by_gid: Mapping[
        int,
        LinuxResource
    ]

    sockets_by_inode: Mapping[
        int,
        LinuxResource
    ]

    namespaces_by_identity: Mapping[
        tuple[str, int],
        LinuxResource
    ]

    cgroups_by_path: Mapping[
        str,
        tuple[
            LinuxResource,
            ...
        ],
    ]

    block_devices_by_number: Mapping[
        tuple[int, int],
        LinuxResource
    ]

    block_devices_by_path: Mapping[
        str,
        LinuxResource
    ]

    services_by_name: Mapping[
        str,
        LinuxResource
    ]

    containers_by_id: Mapping[
        str,
        tuple[
            LinuxResource,
            ...
        ],
    ]

    images_by_id: Mapping[
        str,
        tuple[
            LinuxResource,
            ...
        ],
    ]

    interfaces_by_name: Mapping[
        str,
        LinuxResource
    ]

    packages_by_name: Mapping[
        str,
        tuple[
            LinuxResource,
            ...
        ],
    ]

    modules_by_name: Mapping[
        str,
        LinuxResource
    ]


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxTopology:
    """Normalized Linux resource graph."""

    resources: tuple[
        LinuxResource,
        ...
    ] = ()

    relationships: tuple[
        LinuxRelationship,
        ...
    ] = ()

    indexes: (
        LinuxResourceIndexes
        | None
    ) = None

    attributes: Mapping[
        str,
        Any,
    ] = field(
        default_factory=lambda:
            MappingProxyType({})
    )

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
            "relationships",
            tuple(
                self.relationships
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            MappingProxyType(
                dict(
                    self.attributes
                )
            ),
        )


# ---------------------------------------------------------------------------
# Attribute helpers
# ---------------------------------------------------------------------------

def _integer(
    value: Any,
) -> int | None:
    """Parse an optional integer."""

    if value is None:
        return None

    if isinstance(
        value,
        bool,
    ):
        return int(value)

    try:
        return int(
            str(value).strip(),
            10,
        )

    except ValueError:
        return None


def _text(
    value: Any,
) -> str | None:
    """Normalize optional text."""

    if value is None:
        return None

    selected = str(
        value
    ).strip()

    return (
        selected
        if selected
        else None
    )


def _attribute(
    resource: LinuxResource,
    *names: str,
) -> Any:
    """Return first available resource attribute."""

    for name in names:
        if name in resource.attributes:
            value = resource.attributes[
                name
            ]

            if value is not None:
                return value

        if name in resource.labels:
            value = resource.labels[
                name
            ]

            if value is not None:
                return value

    return None


def normalize_cgroup_path(
    value: str,
) -> str:
    """Normalize hierarchy-relative cgroup path."""

    selected = str(
        value
    ).strip()

    if not selected:
        return "/"

    selected = (
        "/"
        + selected.lstrip("/")
    )

    return os.path.normpath(
        selected
    )


def _container_id_candidates(
    value: str | None,
) -> tuple[str, ...]:
    """Return normalized container-ID join candidates."""

    if not value:
        return ()

    selected = value.strip()

    if not selected:
        return ()

    candidates = {
        selected,
    }

    if selected.startswith(
        "docker://"
    ):
        candidates.add(
            selected[
                len("docker://"):
            ]
        )

    if selected.startswith(
        "containerd://"
    ):
        candidates.add(
            selected[
                len("containerd://"):
            ]
        )

    if selected.startswith(
        "cri-o://"
    ):
        candidates.add(
            selected[
                len("cri-o://"):
            ]
        )

    return tuple(
        sorted(
            candidates
        )
    )


# ---------------------------------------------------------------------------
# Resource indexing
# ---------------------------------------------------------------------------

def build_resource_indexes(
    resources: Sequence[
        LinuxResource
    ],
) -> LinuxResourceIndexes:
    """Build cross-domain resource indexes."""

    by_id: dict[
        str,
        LinuxResource
    ] = {}

    by_kind_mutable: defaultdict[
        LinuxResourceKind,
        list[
            LinuxResource
        ],
    ] = defaultdict(list)

    processes_by_pid: dict[
        int,
        LinuxResource
    ] = {}

    users_by_uid: dict[
        int,
        LinuxResource
    ] = {}

    groups_by_gid: dict[
        int,
        LinuxResource
    ] = {}

    sockets_by_inode: dict[
        int,
        LinuxResource
    ] = {}

    namespaces_by_identity: dict[
        tuple[str, int],
        LinuxResource
    ] = {}

    cgroups_by_path_mutable: defaultdict[
        str,
        list[
            LinuxResource
        ],
    ] = defaultdict(list)

    block_devices_by_number: dict[
        tuple[int, int],
        LinuxResource
    ] = {}

    block_devices_by_path: dict[
        str,
        LinuxResource
    ] = {}

    services_by_name: dict[
        str,
        LinuxResource
    ] = {}

    containers_by_id_mutable: defaultdict[
        str,
        list[
            LinuxResource
        ],
    ] = defaultdict(list)

    images_by_id_mutable: defaultdict[
        str,
        list[
            LinuxResource
        ],
    ] = defaultdict(list)

    interfaces_by_name: dict[
        str,
        LinuxResource
    ] = {}

    packages_by_name_mutable: defaultdict[
        str,
        list[
            LinuxResource
        ],
    ] = defaultdict(list)

    modules_by_name: dict[
        str,
        LinuxResource
    ] = {}

    for resource in resources:
        by_id[
            resource.resource_id
        ] = resource

        by_kind_mutable[
            resource.kind
        ].append(resource)

        if (
            resource.kind
            == LinuxResourceKind.PROCESS
        ):
            pid = _integer(
                _attribute(
                    resource,
                    "process.pid",
                    "pid",
                )
            )

            if pid is not None:
                processes_by_pid[
                    pid
                ] = resource

        elif (
            resource.kind
            == LinuxResourceKind.USER
        ):
            uid = _integer(
                _attribute(
                    resource,
                    "uid",
                )
            )

            if uid is not None:
                users_by_uid[
                    uid
                ] = resource

        elif (
            resource.kind
            == LinuxResourceKind.GROUP
        ):
            gid = _integer(
                _attribute(
                    resource,
                    "gid",
                )
            )

            if gid is not None:
                groups_by_gid[
                    gid
                ] = resource

        elif (
            resource.kind
            == LinuxResourceKind.SOCKET
        ):
            inode = _integer(
                _attribute(
                    resource,
                    "socket.inode",
                    "inode",
                )
            )

            if inode is not None:
                sockets_by_inode[
                    inode
                ] = resource

        elif (
            resource.kind
            == LinuxResourceKind.NAMESPACE
        ):
            namespace_type = _text(
                _attribute(
                    resource,
                    "namespace.type",
                    "namespace_type",
                )
            )

            inode = _integer(
                _attribute(
                    resource,
                    "namespace.inode",
                    "inode",
                )
            )

            if (
                namespace_type
                and inode is not None
            ):
                namespaces_by_identity[
                    (
                        namespace_type,
                        inode,
                    )
                ] = resource

        elif (
            resource.kind
            == LinuxResourceKind.CGROUP
        ):
            path = _text(
                _attribute(
                    resource,
                    "cgroup.path",
                    "path",
                )
            )

            if path:
                cgroups_by_path_mutable[
                    normalize_cgroup_path(
                        path
                    )
                ].append(resource)

        elif resource.kind in {
            LinuxResourceKind.BLOCK_DEVICE,
            LinuxResourceKind.PARTITION,
        }:
            major = _integer(
                _attribute(
                    resource,
                    "major",
                )
            )

            minor = _integer(
                _attribute(
                    resource,
                    "minor",
                )
            )

            if (
                major is not None
                and minor is not None
            ):
                block_devices_by_number[
                    (
                        major,
                        minor,
                    )
                ] = resource

            for path_value in (
                _attribute(
                    resource,
                    "device_path",
                ),
                (
                    "/dev/"
                    + str(
                        _attribute(
                            resource,
                            "kernel_name",
                            "device.name",
                        )
                    )
                    if _attribute(
                        resource,
                        "kernel_name",
                        "device.name",
                    )
                    else None
                ),
            ):
                path = _text(
                    path_value
                )

                if path:
                    block_devices_by_path[
                        path
                    ] = resource

            mapper_name = _text(
                _attribute(
                    resource,
                    "device_mapper_name",
                )
            )

            if mapper_name:
                block_devices_by_path[
                    (
                        "/dev/mapper/"
                        + mapper_name
                    )
                ] = resource

        elif (
            resource.kind
            == LinuxResourceKind.SERVICE
        ):
            services_by_name[
                resource.name
            ] = resource

        elif (
            resource.kind
            == LinuxResourceKind.CONTAINER
        ):
            container_id = _text(
                _attribute(
                    resource,
                    "container.id",
                    "container_id",
                )
            )

            for candidate in (
                _container_id_candidates(
                    container_id
                )
            ):
                containers_by_id_mutable[
                    candidate
                ].append(
                    resource
                )

        elif (
            resource.kind
            == LinuxResourceKind.CONTAINER_IMAGE
        ):
            image_id = _text(
                _attribute(
                    resource,
                    "container.image.id",
                    "image_id",
                )
            )

            if image_id:
                images_by_id_mutable[
                    image_id
                ].append(
                    resource
                )

            tags = _attribute(
                resource,
                "repository_tags",
            )

            if isinstance(
                tags,
                (
                    tuple,
                    list,
                ),
            ):
                for tag in tags:
                    selected = _text(
                        tag
                    )

                    if selected:
                        images_by_id_mutable[
                            selected
                        ].append(
                            resource
                        )

        elif (
            resource.kind
            == LinuxResourceKind.INTERFACE
        ):
            name = _text(
                _attribute(
                    resource,
                    "network.interface.name",
                )
            ) or resource.name

            if name:
                interfaces_by_name[
                    name
                ] = resource

        elif (
            resource.kind
            == LinuxResourceKind.PACKAGE
        ):
            package_name = _text(
                _attribute(
                    resource,
                    "package.name",
                    "name",
                )
            ) or resource.name

            if package_name:
                packages_by_name_mutable[
                    package_name
                ].append(
                    resource
                )

        elif (
            resource.kind
            == LinuxResourceKind.KERNEL_MODULE
        ):
            module_name = _text(
                _attribute(
                    resource,
                    "kernel.module.name",
                )
            ) or resource.name

            if module_name:
                modules_by_name[
                    module_name
                ] = resource

    return LinuxResourceIndexes(
        by_id=MappingProxyType(
            by_id
        ),
        by_kind=MappingProxyType(
            {
                kind: tuple(values)
                for kind, values
                in by_kind_mutable.items()
            }
        ),
        processes_by_pid=(
            MappingProxyType(
                processes_by_pid
            )
        ),
        users_by_uid=(
            MappingProxyType(
                users_by_uid
            )
        ),
        groups_by_gid=(
            MappingProxyType(
                groups_by_gid
            )
        ),
        sockets_by_inode=(
            MappingProxyType(
                sockets_by_inode
            )
        ),
        namespaces_by_identity=(
            MappingProxyType(
                namespaces_by_identity
            )
        ),
        cgroups_by_path=(
            MappingProxyType(
                {
                    key: tuple(values)
                    for key, values
                    in cgroups_by_path_mutable.items()
                }
            )
        ),
        block_devices_by_number=(
            MappingProxyType(
                block_devices_by_number
            )
        ),
        block_devices_by_path=(
            MappingProxyType(
                block_devices_by_path
            )
        ),
        services_by_name=(
            MappingProxyType(
                services_by_name
            )
        ),
        containers_by_id=(
            MappingProxyType(
                {
                    key: tuple(values)
                    for key, values
                    in containers_by_id_mutable.items()
                }
            )
        ),
        images_by_id=(
            MappingProxyType(
                {
                    key: tuple(values)
                    for key, values
                    in images_by_id_mutable.items()
                }
            )
        ),
        interfaces_by_name=(
            MappingProxyType(
                interfaces_by_name
            )
        ),
        packages_by_name=(
            MappingProxyType(
                {
                    key: tuple(values)
                    for key, values
                    in packages_by_name_mutable.items()
                }
            )
        ),
        modules_by_name=(
            MappingProxyType(
                modules_by_name
            )
        ),
    )


# ---------------------------------------------------------------------------
# Resource deduplication
# ---------------------------------------------------------------------------

def _resource_score(
    resource: LinuxResource,
) -> tuple[int, int, int]:
    """
    Score richer resources above lightweight references.

    A dedicated collector normally has more attributes and labels than the
    lightweight reference created by another domain.
    """

    return (
        len(
            resource.attributes
        ),
        len(
            resource.labels
        ),
        1
        if resource.parent_resource_id
        else 0,
    )


def merge_resources(
    existing: LinuxResource,
    incoming: LinuxResource,
) -> LinuxResource:
    """Merge two resources with the same resource ID."""

    preferred, secondary = (
        (
            incoming,
            existing,
        )
        if _resource_score(
            incoming
        )
        > _resource_score(
            existing
        )
        else (
            existing,
            incoming,
        )
    )

    attributes = {
        **dict(
            secondary.attributes
        ),
        **dict(
            preferred.attributes
        ),
    }

    labels = {
        **dict(
            secondary.labels
        ),
        **dict(
            preferred.labels
        ),
    }

    return LinuxResource(
        resource_id=(
            preferred.resource_id
        ),
        kind=preferred.kind,
        name=(
            preferred.name
            or secondary.name
        ),
        state=(
            preferred.state
        ),
        observed_at=max(
            preferred.observed_at,
            secondary.observed_at,
        ),
        parent_resource_id=(
            preferred.parent_resource_id
            or secondary.parent_resource_id
        ),
        attributes=attributes,
        labels=labels,
    )


def deduplicate_resources(
    resources: Iterable[
        LinuxResource
    ],
) -> tuple[
    LinuxResource,
    ...
]:
    """Deduplicate resources by canonical ID."""

    selected: dict[
        str,
        LinuxResource
    ] = {}

    for resource in resources:
        existing = selected.get(
            resource.resource_id
        )

        if existing is None:
            selected[
                resource.resource_id
            ] = resource
        else:
            selected[
                resource.resource_id
            ] = merge_resources(
                existing,
                resource,
            )

    return tuple(
        sorted(
            selected.values(),
            key=lambda item: (
                item.kind.value,
                item.resource_id,
            ),
        )
    )


# ---------------------------------------------------------------------------
# Relationship deduplication
# ---------------------------------------------------------------------------

def relationship_identity(
    relationship: LinuxRelationship,
) -> tuple[
    str,
    str,
    str,
    tuple[
        tuple[
            str,
            str,
        ],
        ...
    ],
]:
    """Return a deterministic relationship identity."""

    identity_attributes = tuple(
        sorted(
            (
                str(key),
                repr(value),
            )
            for key, value
            in relationship.attributes.items()
            if key in {
                "membership_type",
                "relationship_role",
                "identity_type",
                "systemd.relationship",
                "usage_type",
                "network.relationship",
                "storage.relationship",
                "namespace.type",
                "process.role",
                "main",
                "control",
                "effective",
            }
        )
    )

    return (
        relationship.source_resource_id,
        relationship.target_resource_id,
        relationship.relationship.value,
        identity_attributes,
    )


def deduplicate_relationships(
    relationships: Iterable[
        LinuxRelationship
    ],
) -> tuple[
    LinuxRelationship,
    ...
]:
    """Deduplicate equivalent graph edges."""

    selected: dict[
        tuple[
            str,
            str,
            str,
            tuple[
                tuple[
                    str,
                    str,
                ],
                ...
            ],
        ],
        LinuxRelationship,
    ] = {}

    for relationship in relationships:
        key = relationship_identity(
            relationship
        )

        existing = selected.get(key)

        if existing is None:
            selected[key] = (
                relationship
            )
            continue

        attributes = {
            **dict(
                existing.attributes
            ),
            **dict(
                relationship.attributes
            ),
        }

        selected[key] = (
            LinuxRelationship(
                source_resource_id=(
                    relationship.source_resource_id
                ),
                target_resource_id=(
                    relationship.target_resource_id
                ),
                relationship=(
                    relationship.relationship
                ),
                observed_at=max(
                    existing.observed_at,
                    relationship.observed_at,
                ),
                attributes=attributes,
            )
        )

    return tuple(
        sorted(
            selected.values(),
            key=lambda item: (
                item.source_resource_id,
                item.relationship.value,
                item.target_resource_id,
            ),
        )
    )


# ---------------------------------------------------------------------------
# Generic relationship constructor
# ---------------------------------------------------------------------------

def _relationship(
    source: LinuxResource,
    target: LinuxResource,
    relationship: LinuxRelationshipType,
    *,
    observed_at: Any,
    evidence: str,
    attributes: Mapping[
        str,
        Any
    ] | None = None,
) -> LinuxRelationship:
    """Build an inferred relationship with provenance."""

    return LinuxRelationship(
        source_resource_id=(
            source.resource_id
        ),
        target_resource_id=(
            target.resource_id
        ),
        relationship=relationship,
        observed_at=observed_at,
        attributes={
            "inferred": True,
            "evidence": evidence,
            **dict(
                attributes
                or {}
            ),
        },
    )


# ---------------------------------------------------------------------------
# Process relationships
# ---------------------------------------------------------------------------

def infer_process_identity_relationships(
    indexes: LinuxResourceIndexes,
    *,
    observed_at: Any,
) -> tuple[
    LinuxRelationship,
    ...
]:
    """Connect processes to effective users and groups."""

    output: list[
        LinuxRelationship
    ] = []

    for process in (
        indexes.by_kind.get(
            LinuxResourceKind.PROCESS,
            (),
        )
    ):
        uid = _integer(
            _attribute(
                process,
                "effective_uid",
            )
        )

        gid = _integer(
            _attribute(
                process,
                "effective_gid",
            )
        )

        user = (
            indexes.users_by_uid.get(
                uid
            )
            if uid is not None
            else None
        )

        group = (
            indexes.groups_by_gid.get(
                gid
            )
            if gid is not None
            else None
        )

        if user is not None:
            output.append(
                _relationship(
                    process,
                    user,
                    LinuxRelationshipType.RUNS_AS,
                    observed_at=(
                        observed_at
                    ),
                    evidence=(
                        "process.effective_uid"
                    ),
                    attributes={
                        "identity_type": "user",
                        "effective": True,
                    },
                )
            )

        if group is not None:
            output.append(
                _relationship(
                    process,
                    group,
                    LinuxRelationshipType.RUNS_AS,
                    observed_at=(
                        observed_at
                    ),
                    evidence=(
                        "process.effective_gid"
                    ),
                    attributes={
                        "identity_type": "group",
                        "effective": True,
                    },
                )
            )

    return tuple(output)


def infer_process_parent_relationships(
    indexes: LinuxResourceIndexes,
    *,
    observed_at: Any,
) -> tuple[
    LinuxRelationship,
    ...
]:
    """Connect parent processes to child processes."""

    output: list[
        LinuxRelationship
    ] = []

    for pid, process in (
        indexes.processes_by_pid.items()
    ):
        ppid = _integer(
            _attribute(
                process,
                "ppid",
            )
        )

        if (
            ppid is None
            or ppid <= 0
            or ppid == pid
        ):
            continue

        parent = (
            indexes.processes_by_pid.get(
                ppid
            )
        )

        if parent is None:
            continue

        output.append(
            _relationship(
                parent,
                process,
                LinuxRelationshipType.RUNS,
                observed_at=(
                    observed_at
                ),
                evidence="process.ppid",
                attributes={
                    "relationship_role": (
                        "parent_process"
                    ),
                },
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# Services
# ---------------------------------------------------------------------------

def infer_service_process_relationships(
    indexes: LinuxResourceIndexes,
    *,
    observed_at: Any,
) -> tuple[
    LinuxRelationship,
    ...
]:
    """Connect services to main/control processes."""

    output: list[
        LinuxRelationship
    ] = []

    for service in (
        indexes.by_kind.get(
            LinuxResourceKind.SERVICE,
            (),
        )
    ):
        candidates = (
            (
                "main_pid",
                True,
                False,
            ),
            (
                "exec_main_pid",
                True,
                False,
            ),
            (
                "control_pid",
                False,
                True,
            ),
        )

        seen: set[int] = set()

        for (
            attribute_name,
            main,
            control,
        ) in candidates:
            pid = _integer(
                _attribute(
                    service,
                    attribute_name,
                )
            )

            if (
                pid is None
                or pid <= 0
                or pid in seen
            ):
                continue

            seen.add(pid)

            process = (
                indexes.processes_by_pid.get(
                    pid
                )
            )

            if process is None:
                continue

            output.append(
                _relationship(
                    service,
                    process,
                    LinuxRelationshipType.RUNS,
                    observed_at=(
                        observed_at
                    ),
                    evidence=(
                        "service."
                        + attribute_name
                    ),
                    attributes={
                        "process.pid": pid,
                        "main": main,
                        "control": control,
                    },
                )
            )

    return tuple(output)


# ---------------------------------------------------------------------------
# Namespace relationships
# ---------------------------------------------------------------------------

def infer_process_namespace_relationships(
    indexes: LinuxResourceIndexes,
    *,
    observed_at: Any,
) -> tuple[
    LinuxRelationship,
    ...
]:
    """
    Connect process resources to namespaces from rich namespace membership.

    namespaces.py stores explicit PID membership, so this is stronger than
    trying to infer from names or container metadata.
    """

    output: list[
        LinuxRelationship
    ] = []

    for namespace in (
        indexes.by_kind.get(
            LinuxResourceKind.NAMESPACE,
            (),
        )
    ):
        namespace_type = _text(
            _attribute(
                namespace,
                "namespace.type",
                "namespace_type",
            )
        )

        members = _attribute(
            namespace,
            "members",
        )

        if not isinstance(
            members,
            (
                tuple,
                list,
            ),
        ):
            continue

        for member in members:
            if not isinstance(
                member,
                Mapping,
            ):
                continue

            pid = _integer(
                member.get("pid")
            )

            if pid is None:
                continue

            process = (
                indexes.processes_by_pid.get(
                    pid
                )
            )

            if process is None:
                continue

            output.append(
                _relationship(
                    process,
                    namespace,
                    LinuxRelationshipType.BELONGS_TO,
                    observed_at=(
                        observed_at
                    ),
                    evidence=(
                        "namespace.members.pid"
                    ),
                    attributes={
                        "membership_type": (
                            "namespace"
                        ),
                        "namespace.type": (
                            namespace_type
                        ),
                        "namespace_pid": (
                            member.get(
                                "namespace_pid"
                            )
                        ),
                        "leader": (
                            member.get(
                                "leader"
                            )
                        ),
                    },
                )
            )

    return tuple(output)


# ---------------------------------------------------------------------------
# Cgroup relationships
# ---------------------------------------------------------------------------

def infer_process_cgroup_relationships(
    indexes: LinuxResourceIndexes,
    *,
    observed_at: Any,
) -> tuple[
    LinuxRelationship,
    ...
]:
    """Connect cgroup members to process resources."""

    output: list[
        LinuxRelationship
    ] = []

    for cgroup in (
        indexes.by_kind.get(
            LinuxResourceKind.CGROUP,
            (),
        )
    ):
        processes = _attribute(
            cgroup,
            "processes",
        )

        if not isinstance(
            processes,
            (
                tuple,
                list,
            ),
        ):
            continue

        for value in processes:
            pid = _integer(value)

            if pid is None:
                continue

            process = (
                indexes.processes_by_pid.get(
                    pid
                )
            )

            if process is None:
                continue

            output.append(
                _relationship(
                    process,
                    cgroup,
                    LinuxRelationshipType.BELONGS_TO,
                    observed_at=(
                        observed_at
                    ),
                    evidence=(
                        "cgroup.processes"
                    ),
                    attributes={
                        "membership_type": (
                            "cgroup"
                        ),
                        "process.pid": pid,
                    },
                )
            )

    return tuple(output)


def infer_service_cgroup_relationships(
    indexes: LinuxResourceIndexes,
    *,
    observed_at: Any,
) -> tuple[
    LinuxRelationship,
    ...
]:
    """Connect systemd services to canonical cgroups."""

    output: list[
        LinuxRelationship
    ] = []

    for service in (
        indexes.by_kind.get(
            LinuxResourceKind.SERVICE,
            (),
        )
    ):
        path = _text(
            _attribute(
                service,
                "control_group",
            )
        )

        if not path:
            continue

        candidates = (
            indexes.cgroups_by_path.get(
                normalize_cgroup_path(
                    path
                ),
                (),
            )
        )

        for cgroup in candidates:
            output.append(
                _relationship(
                    service,
                    cgroup,
                    LinuxRelationshipType.BELONGS_TO,
                    observed_at=(
                        observed_at
                    ),
                    evidence=(
                        "service.control_group"
                    ),
                    attributes={
                        "membership_type": (
                            "cgroup"
                        ),
                    },
                )
            )

    return tuple(output)


# ---------------------------------------------------------------------------
# Containers
# ---------------------------------------------------------------------------

def infer_container_process_relationships(
    indexes: LinuxResourceIndexes,
    *,
    observed_at: Any,
) -> tuple[
    LinuxRelationship,
    ...
]:
    """Connect containers to their host-visible init processes."""

    output: list[
        LinuxRelationship
    ] = []

    for container in (
        indexes.by_kind.get(
            LinuxResourceKind.CONTAINER,
            (),
        )
    ):
        pid = _integer(
            _attribute(
                container,
                "pid",
            )
        )

        if (
            pid is None
            or pid <= 0
        ):
            continue

        process = (
            indexes.processes_by_pid.get(
                pid
            )
        )

        if process is None:
            continue

        output.append(
            _relationship(
                container,
                process,
                LinuxRelationshipType.RUNS,
                observed_at=(
                    observed_at
                ),
                evidence="container.pid",
                attributes={
                    "process.pid": pid,
                    "process.role": (
                        "container_init"
                    ),
                },
            )
        )

    return tuple(output)


def infer_container_namespace_relationships(
    indexes: LinuxResourceIndexes,
    *,
    observed_at: Any,
) -> tuple[
    LinuxRelationship,
    ...
]:
    """
    Connect a container to every namespace containing its init PID.

    This avoids runtime-specific namespace path parsing.
    """

    output: list[
        LinuxRelationship
    ] = []

    namespaces_by_pid: defaultdict[
        int,
        list[
            LinuxResource
        ],
    ] = defaultdict(list)

    for namespace in (
        indexes.by_kind.get(
            LinuxResourceKind.NAMESPACE,
            (),
        )
    ):
        members = _attribute(
            namespace,
            "members",
        )

        if not isinstance(
            members,
            (
                tuple,
                list,
            ),
        ):
            continue

        for member in members:
            if not isinstance(
                member,
                Mapping,
            ):
                continue

            pid = _integer(
                member.get("pid")
            )

            if pid is not None:
                namespaces_by_pid[
                    pid
                ].append(
                    namespace
                )

    for container in (
        indexes.by_kind.get(
            LinuxResourceKind.CONTAINER,
            (),
        )
    ):
        pid = _integer(
            _attribute(
                container,
                "pid",
            )
        )

        if pid is None:
            continue

        for namespace in (
            namespaces_by_pid.get(
                pid,
                (),
            )
        ):
            output.append(
                _relationship(
                    container,
                    namespace,
                    LinuxRelationshipType.BELONGS_TO,
                    observed_at=(
                        observed_at
                    ),
                    evidence=(
                        "container.pid + "
                        "namespace.members.pid"
                    ),
                    attributes={
                        "membership_type": (
                            "namespace"
                        ),
                        "namespace.type": (
                            _attribute(
                                namespace,
                                "namespace.type",
                                "namespace_type",
                            )
                        ),
                        "container_init_pid": (
                            pid
                        ),
                    },
                )
            )

    return tuple(output)


def infer_container_cgroup_relationships(
    indexes: LinuxResourceIndexes,
    *,
    observed_at: Any,
) -> tuple[
    LinuxRelationship,
    ...
]:
    """Connect containers to cgroups using explicit path or init PID."""

    output: list[
        LinuxRelationship
    ] = []

    cgroups_by_pid: defaultdict[
        int,
        list[
            LinuxResource
        ],
    ] = defaultdict(list)

    for cgroup in (
        indexes.by_kind.get(
            LinuxResourceKind.CGROUP,
            (),
        )
    ):
        members = _attribute(
            cgroup,
            "processes",
        )

        if isinstance(
            members,
            (
                tuple,
                list,
            ),
        ):
            for value in members:
                pid = _integer(value)

                if pid is not None:
                    cgroups_by_pid[
                        pid
                    ].append(
                        cgroup
                    )

    for container in (
        indexes.by_kind.get(
            LinuxResourceKind.CONTAINER,
            (),
        )
    ):
        selected: dict[
            str,
            tuple[
                LinuxResource,
                str,
            ],
        ] = {}

        for attribute_name in (
            "cgroup_path",
            "cgroup_parent",
        ):
            path = _text(
                _attribute(
                    container,
                    attribute_name,
                )
            )

            if not path:
                continue

            for cgroup in (
                indexes.cgroups_by_path.get(
                    normalize_cgroup_path(
                        path
                    ),
                    (),
                )
            ):
                selected[
                    cgroup.resource_id
                ] = (
                    cgroup,
                    (
                        "container."
                        + attribute_name
                    ),
                )

        pid = _integer(
            _attribute(
                container,
                "pid",
            )
        )

        if pid is not None:
            for cgroup in (
                cgroups_by_pid.get(
                    pid,
                    (),
                )
            ):
                selected.setdefault(
                    cgroup.resource_id,
                    (
                        cgroup,
                        (
                            "container.pid + "
                            "cgroup.processes"
                        ),
                    ),
                )

        for cgroup, evidence in (
            selected.values()
        ):
            output.append(
                _relationship(
                    container,
                    cgroup,
                    LinuxRelationshipType.BELONGS_TO,
                    observed_at=(
                        observed_at
                    ),
                    evidence=evidence,
                    attributes={
                        "membership_type": (
                            "cgroup"
                        ),
                    },
                )
            )

    return tuple(output)


def infer_container_image_relationships(
    indexes: LinuxResourceIndexes,
    *,
    observed_at: Any,
) -> tuple[
    LinuxRelationship,
    ...
]:
    """Connect containers to exact image IDs/tags."""

    output: list[
        LinuxRelationship
    ] = []

    for container in (
        indexes.by_kind.get(
            LinuxResourceKind.CONTAINER,
            (),
        )
    ):
        candidates: list[str] = []

        for name in (
            "image_id",
            "image",
        ):
            value = _text(
                _attribute(
                    container,
                    name,
                )
            )

            if value:
                candidates.append(
                    value
                )

        seen: set[str] = set()

        for candidate in candidates:
            for image in (
                indexes.images_by_id.get(
                    candidate,
                    (),
                )
            ):
                # Do not join two different runtime ecosystems solely by
                # human-readable image tag.
                container_runtime = _text(
                    _attribute(
                        container,
                        "container.runtime",
                        "runtime",
                    )
                )

                image_runtime = _text(
                    _attribute(
                        image,
                        "container.runtime",
                        "runtime",
                    )
                )

                if (
                    container_runtime
                    and image_runtime
                    and container_runtime
                    != image_runtime
                ):
                    continue

                if image.resource_id in seen:
                    continue

                seen.add(
                    image.resource_id
                )

                output.append(
                    _relationship(
                        container,
                        image,
                        LinuxRelationshipType.USES,
                        observed_at=(
                            observed_at
                        ),
                        evidence=(
                            "container.image_id/image"
                        ),
                        attributes={
                            "usage_type": (
                                "container_image"
                            ),
                        },
                    )
                )

    return tuple(output)


# ---------------------------------------------------------------------------
# Sockets
# ---------------------------------------------------------------------------

def infer_socket_process_relationships(
    indexes: LinuxResourceIndexes,
    *,
    observed_at: Any,
) -> tuple[
    LinuxRelationship,
    ...
]:
    """Connect sockets to owning processes from socket owner metadata."""

    output: list[
        LinuxRelationship
    ] = []

    for socket_resource in (
        indexes.by_kind.get(
            LinuxResourceKind.SOCKET,
            (),
        )
    ):
        owners = _attribute(
            socket_resource,
            "owners",
        )

        state = (
            _text(
                _attribute(
                    socket_resource,
                    "state",
                )
            )
            or ""
        ).lower()

        if not isinstance(
            owners,
            (
                tuple,
                list,
            ),
        ):
            continue

        relationship_type = (
            LinuxRelationshipType.LISTENS_ON
            if state in {
                "listen",
                "listening",
            }
            else LinuxRelationshipType.CONNECTS_TO
        )

        for owner in owners:
            if not isinstance(
                owner,
                Mapping,
            ):
                continue

            pid = _integer(
                owner.get("pid")
            )

            if pid is None:
                continue

            process = (
                indexes.processes_by_pid.get(
                    pid
                )
            )

            if process is None:
                continue

            output.append(
                _relationship(
                    process,
                    socket_resource,
                    relationship_type,
                    observed_at=(
                        observed_at
                    ),
                    evidence=(
                        "socket.owners.pid"
                    ),
                    attributes={
                        "process.pid": pid,
                        "file_descriptor": (
                            owner.get(
                                "file_descriptor"
                            )
                        ),
                    },
                )
            )

    return tuple(output)


# ---------------------------------------------------------------------------
# Filesystem / block topology
# ---------------------------------------------------------------------------

def infer_mount_device_relationships(
    indexes: LinuxResourceIndexes,
    *,
    observed_at: Any,
) -> tuple[
    LinuxRelationship,
    ...
]:
    """Connect mount/filesystem resources to block-device resources."""

    output: list[
        LinuxRelationship
    ] = []

    mounts = indexes.by_kind.get(
        LinuxResourceKind.MOUNT,
        (),
    )

    filesystems = (
        indexes.by_kind.get(
            LinuxResourceKind.FILESYSTEM,
            (),
        )
    )

    filesystems_by_source: defaultdict[
        str,
        list[
            LinuxResource
        ],
    ] = defaultdict(list)

    for filesystem in filesystems:
        source = _text(
            _attribute(
                filesystem,
                "source",
            )
        )

        if source:
            filesystems_by_source[
                source
            ].append(
                filesystem
            )

    for filesystem in filesystems:
        source = _text(
            _attribute(
                filesystem,
                "source",
            )
        )

        if not source:
            continue

        device = (
            indexes.block_devices_by_path.get(
                source
            )
        )

        if device is None:
            continue

        output.append(
            _relationship(
                filesystem,
                device,
                LinuxRelationshipType.BACKED_BY,
                observed_at=(
                    observed_at
                ),
                evidence=(
                    "filesystem.source == "
                    "block_device.device_path"
                ),
            )
        )

    for mount in mounts:
        major = _integer(
            _attribute(
                mount,
                "major",
            )
        )

        minor = _integer(
            _attribute(
                mount,
                "minor",
            )
        )

        source = _text(
            _attribute(
                mount,
                "source",
            )
        )

        device: (
            LinuxResource
            | None
        ) = None

        if (
            major is not None
            and minor is not None
        ):
            device = (
                indexes.block_devices_by_number.get(
                    (
                        major,
                        minor,
                    )
                )
            )

        if (
            device is None
            and source
        ):
            device = (
                indexes.block_devices_by_path.get(
                    source
                )
            )

        if device is not None:
            output.append(
                _relationship(
                    mount,
                    device,
                    LinuxRelationshipType.BACKED_BY,
                    observed_at=(
                        observed_at
                    ),
                    evidence=(
                        "mount major:minor/source"
                    ),
                )
            )

        if source:
            for filesystem in (
                filesystems_by_source.get(
                    source,
                    (),
                )
            ):
                output.append(
                    _relationship(
                        filesystem,
                        mount,
                        LinuxRelationshipType.MOUNTED_ON,
                        observed_at=(
                            observed_at
                        ),
                        evidence=(
                            "filesystem.source == "
                            "mount.source"
                        ),
                    )
                )

    return tuple(output)


def infer_block_parent_relationships(
    indexes: LinuxResourceIndexes,
    *,
    observed_at: Any,
) -> tuple[
    LinuxRelationship,
    ...
]:
    """Connect partitions/device-mapper children to parent devices."""

    output: list[
        LinuxRelationship
    ] = []

    devices = (
        *indexes.by_kind.get(
            LinuxResourceKind.BLOCK_DEVICE,
            (),
        ),
        *indexes.by_kind.get(
            LinuxResourceKind.PARTITION,
            (),
        ),
    )

    by_name = {
        _text(
            _attribute(
                resource,
                "kernel_name",
                "device.name",
            )
        ): resource
        for resource
        in devices
        if _text(
            _attribute(
                resource,
                "kernel_name",
                "device.name",
            )
        )
    }

    for device in devices:
        parent_name = _text(
            _attribute(
                device,
                "parent_name",
            )
        )

        if not parent_name:
            continue

        parent = by_name.get(
            parent_name
        )

        if parent is None:
            continue

        output.append(
            _relationship(
                device,
                parent,
                LinuxRelationshipType.BACKED_BY,
                observed_at=(
                    observed_at
                ),
                evidence=(
                    "block_device.parent_name"
                ),
                attributes={
                    "storage.relationship": (
                        "parent_device"
                    ),
                },
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# Kernel module dependencies
# ---------------------------------------------------------------------------

def infer_kernel_module_relationships(
    indexes: LinuxResourceIndexes,
    *,
    observed_at: Any,
) -> tuple[
    LinuxRelationship,
    ...
]:
    """Connect loaded kernel modules to dependency modules."""

    output: list[
        LinuxRelationship
    ] = []

    for module in (
        indexes.by_kind.get(
            LinuxResourceKind.KERNEL_MODULE,
            (),
        )
    ):
        dependencies = _attribute(
            module,
            "dependencies",
        )

        if not isinstance(
            dependencies,
            (
                tuple,
                list,
            ),
        ):
            continue

        for dependency_name in dependencies:
            dependency = (
                indexes.modules_by_name.get(
                    str(
                        dependency_name
                    )
                )
            )

            if dependency is None:
                continue

            output.append(
                _relationship(
                    module,
                    dependency,
                    LinuxRelationshipType.DEPENDS_ON,
                    observed_at=(
                        observed_at
                    ),
                    evidence=(
                        "kernel_module.dependencies"
                    ),
                )
            )

    return tuple(output)


# ---------------------------------------------------------------------------
# Interface / address relationships
# ---------------------------------------------------------------------------

def infer_address_interface_relationships(
    indexes: LinuxResourceIndexes,
    *,
    observed_at: Any,
) -> tuple[
    LinuxRelationship,
    ...
]:
    """Connect address resources to named interfaces."""

    output: list[
        LinuxRelationship
    ] = []

    for address in (
        indexes.by_kind.get(
            LinuxResourceKind.ADDRESS,
            (),
        )
    ):
        interface_name = _text(
            _attribute(
                address,
                "network.interface.name",
                "interface",
            )
        )

        if not interface_name:
            continue

        interface = (
            indexes.interfaces_by_name.get(
                interface_name
            )
        )

        if interface is None:
            continue

        output.append(
            _relationship(
                interface,
                address,
                LinuxRelationshipType.HAS_ADDRESS,
                observed_at=(
                    observed_at
                ),
                evidence=(
                    "network address interface"
                ),
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# Relationship canonicalization
# ---------------------------------------------------------------------------

def _canonical_resource_aliases(
    resources: Sequence[
        LinuxResource
    ],
) -> Mapping[str, str]:
    """
    Build aliases from lightweight resource IDs to rich canonical IDs.

    Most collectors already share canonical IDs. This handles the remaining
    cases where a fallback PID-only or path-based reference was emitted.
    """

    indexes = build_resource_indexes(
        resources
    )

    aliases: dict[
        str,
        str
    ] = {}

    for pid, process in (
        indexes.processes_by_pid.items()
    ):
        suffix = (
            "/process/"
            + str(pid)
        )

        for resource in resources:
            if (
                resource.resource_id
                != process.resource_id
                and resource.resource_id.endswith(
                    suffix
                )
            ):
                aliases[
                    resource.resource_id
                ] = process.resource_id

    return MappingProxyType(
        aliases
    )


def canonicalize_relationships(
    resources: Sequence[
        LinuxResource
    ],
    relationships: Iterable[
        LinuxRelationship
    ],
) -> tuple[
    LinuxRelationship,
    ...
]:
    """Rewrite known lightweight references to canonical IDs."""

    aliases = (
        _canonical_resource_aliases(
            resources
        )
    )

    output: list[
        LinuxRelationship
    ] = []

    for relationship in relationships:
        source = aliases.get(
            relationship.source_resource_id,
            relationship.source_resource_id,
        )

        target = aliases.get(
            relationship.target_resource_id,
            relationship.target_resource_id,
        )

        output.append(
            LinuxRelationship(
                source_resource_id=source,
                target_resource_id=target,
                relationship=(
                    relationship.relationship
                ),
                observed_at=(
                    relationship.observed_at
                ),
                attributes=(
                    relationship.attributes
                ),
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# Graph construction
# ---------------------------------------------------------------------------

def build_linux_topology(
    *,
    resources: Sequence[
        LinuxResource
    ],
    relationships: Sequence[
        LinuxRelationship
    ] = (),
    observed_at: Any | None = None,
) -> LinuxTopology:
    """
    Normalize resources and build the Linux cross-domain topology.

    This is the primary public entry point for relationships.py.
    """

    observed_at = (
        observed_at
        or utc_now()
    )

    normalized_resources = (
        deduplicate_resources(
            resources
        )
    )

    indexes = build_resource_indexes(
        normalized_resources
    )

    inferred: list[
        LinuxRelationship
    ] = []

    builders = (
        infer_process_identity_relationships,
        infer_process_parent_relationships,
        infer_service_process_relationships,
        infer_process_namespace_relationships,
        infer_process_cgroup_relationships,
        infer_service_cgroup_relationships,
        infer_container_process_relationships,
        infer_container_namespace_relationships,
        infer_container_cgroup_relationships,
        infer_container_image_relationships,
        infer_socket_process_relationships,
        infer_mount_device_relationships,
        infer_block_parent_relationships,
        infer_kernel_module_relationships,
        infer_address_interface_relationships,
    )

    builder_counts: dict[
        str,
        int
    ] = {}

    for builder in builders:
        selected = builder(
            indexes,
            observed_at=observed_at,
        )

        builder_counts[
            builder.__name__
        ] = len(selected)

        inferred.extend(selected)

    combined = (
        *relationships,
        *inferred,
    )

    canonical = (
        canonicalize_relationships(
            normalized_resources,
            combined,
        )
    )

    normalized_relationships = (
        deduplicate_relationships(
            canonical
        )
    )

    dangling_relationship_count = sum(
        1
        for relationship
        in normalized_relationships
        if (
            relationship.source_resource_id
            not in indexes.by_id
            or relationship.target_resource_id
            not in indexes.by_id
        )
    )

    relationship_counts: defaultdict[
        str,
        int
    ] = defaultdict(int)

    inferred_count = 0

    for relationship in (
        normalized_relationships
    ):
        relationship_counts[
            relationship.relationship.value
        ] += 1

        if relationship.attributes.get(
            "inferred"
        ):
            inferred_count += 1

    return LinuxTopology(
        resources=normalized_resources,
        relationships=(
            normalized_relationships
        ),
        indexes=build_resource_indexes(
            normalized_resources
        ),
        attributes={
            "resource_count": len(
                normalized_resources
            ),
            "relationship_count": len(
                normalized_relationships
            ),
            "input_relationship_count": (
                len(relationships)
            ),
            "inferred_relationship_count": (
                inferred_count
            ),
            "dangling_relationship_count": (
                dangling_relationship_count
            ),
            "relationship_types": dict(
                sorted(
                    relationship_counts.items()
                )
            ),
            "builders": dict(
                sorted(
                    builder_counts.items()
                )
            ),
        },
    )


# ---------------------------------------------------------------------------
# Convenience indexes for collector.py
# ---------------------------------------------------------------------------

def process_resource_ids(
    topology: LinuxTopology,
) -> Mapping[int, str]:
    """Return PID -> canonical process resource ID."""

    if topology.indexes is None:
        return MappingProxyType({})

    return MappingProxyType(
        {
            pid: resource.resource_id
            for pid, resource
            in topology.indexes.processes_by_pid.items()
        }
    )


def container_process_ids(
    topology: LinuxTopology,
) -> Mapping[str, int]:
    """Return canonical container resource ID -> init PID."""

    if topology.indexes is None:
        return MappingProxyType({})

    output: dict[
        str,
        int
    ] = {}

    for container in (
        topology.indexes.by_kind.get(
            LinuxResourceKind.CONTAINER,
            (),
        )
    ):
        pid = _integer(
            _attribute(
                container,
                "pid",
            )
        )

        if (
            pid is not None
            and pid > 0
        ):
            output[
                container.resource_id
            ] = pid

    return MappingProxyType(
        output
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "LinuxResourceIndexes",
    "LinuxTopology",
    "build_linux_topology",
    "build_resource_indexes",
    "canonicalize_relationships",
    "container_process_ids",
    "deduplicate_relationships",
    "deduplicate_resources",
    "infer_address_interface_relationships",
    "infer_block_parent_relationships",
    "infer_container_cgroup_relationships",
    "infer_container_image_relationships",
    "infer_container_namespace_relationships",
    "infer_container_process_relationships",
    "infer_kernel_module_relationships",
    "infer_mount_device_relationships",
    "infer_process_cgroup_relationships",
    "infer_process_identity_relationships",
    "infer_process_namespace_relationships",
    "infer_process_parent_relationships",
    "infer_service_cgroup_relationships",
    "infer_service_process_relationships",
    "infer_socket_process_relationships",
    "merge_resources",
    "normalize_cgroup_path",
    "process_resource_ids",
    "relationship_identity",
]
