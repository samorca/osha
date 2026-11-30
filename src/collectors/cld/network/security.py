"""
Network security posture analysis for the OSHA cloud collector.

This module analyzes normalized cloud network configuration.

It consumes objects from network/inventory.py and produces provider-neutral
network security findings.

The module evaluates configuration such as:

- security groups
- firewall rules
- ingress rules
- egress rules
- public CIDR exposure
- unrestricted protocol exposure
- broad port-range exposure
- administrative/management port exposure
- interfaces with public addresses
- interfaces attached to exposed security groups
- load balancer public exposure
- missing security-group attachment information
- overlapping/redundant rules
- disabled rules
- explicit deny/reject policies

Important:

This is posture analysis, not an exploitation engine.

The analyzer reports observed configuration and potential risk conditions.
It does not attempt to probe services, bypass firewalls, exploit hosts, or
modify cloud configuration.

Provider-specific security policies must first be normalized through
network/inventory.py.
"""

from __future__ import annotations

import ipaddress
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ..core.models import (
    SecurityFinding,
    Severity,
)
from .inventory import (
    NetworkFirewall,
    NetworkInterface,
    NetworkInventory,
    NetworkSecurityGroup,
    NetworkSecurityRule,
    RuleAction,
    TrafficDirection,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def utc_now() -> datetime:
    """Return timezone-aware UTC time."""

    return datetime.now(
        timezone.utc
    )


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
    """Return immutable shallow mapping."""

    if not values:
        return MappingProxyType({})

    return MappingProxyType(
        dict(values)
    )


# ---------------------------------------------------------------------------
# Finding types
# ---------------------------------------------------------------------------

class NetworkSecurityFindingType(StrEnum):
    """Canonical network security posture finding types."""

    PUBLIC_INTERFACE = (
        "network.public_interface"
    )

    PUBLIC_LOAD_BALANCER = (
        "network.public_load_balancer"
    )

    INTERNET_INGRESS = (
        "network.internet_ingress"
    )

    INTERNET_EGRESS = (
        "network.internet_egress"
    )

    ANY_PROTOCOL_INGRESS = (
        "network.any_protocol_ingress"
    )

    BROAD_PORT_RANGE = (
        "network.broad_port_range"
    )

    MANAGEMENT_PORT_EXPOSED = (
        "network.management_port_exposed"
    )

    DATABASE_PORT_EXPOSED = (
        "network.database_port_exposed"
    )

    SECURITY_GROUP_NOT_ATTACHED = (
        "network.security_group_not_attached"
    )

    PUBLIC_INTERFACE_NO_SECURITY_GROUP = (
        "network.public_interface_no_security_group"
    )

    DISABLED_RULE = (
        "network.disabled_rule"
    )

    REDUNDANT_RULE = (
        "network.redundant_rule"
    )

    EXPLICIT_DENY = (
        "network.explicit_deny"
    )


# ---------------------------------------------------------------------------
# Exposure type
# ---------------------------------------------------------------------------

class ExposureScope(StrEnum):
    """Approximate exposure scope."""

    NONE = "none"

    PRIVATE = "private"

    RESTRICTED_PUBLIC = "restricted_public"

    INTERNET = "internet"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Port classification
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
)
class SensitivePort:
    """Port that commonly deserves additional exposure review."""

    port: int

    service: str

    category: str

    default_severity: Severity


# These are review signals, not claims that a service is vulnerable.
DEFAULT_SENSITIVE_PORTS: Mapping[
    int,
    SensitivePort,
] = MappingProxyType(
    {
        22: SensitivePort(
            port=22,
            service="SSH",
            category="management",
            default_severity=(
                Severity.WARNING
            ),
        ),
        23: SensitivePort(
            port=23,
            service="Telnet",
            category="management",
            default_severity=(
                Severity.ERROR
            ),
        ),
        3389: SensitivePort(
            port=3389,
            service="RDP",
            category="management",
            default_severity=(
                Severity.WARNING
            ),
        ),
        5900: SensitivePort(
            port=5900,
            service="VNC",
            category="management",
            default_severity=(
                Severity.WARNING
            ),
        ),
        3306: SensitivePort(
            port=3306,
            service="MySQL",
            category="database",
            default_severity=(
                Severity.WARNING
            ),
        ),
        5432: SensitivePort(
            port=5432,
            service="PostgreSQL",
            category="database",
            default_severity=(
                Severity.WARNING
            ),
        ),
        1433: SensitivePort(
            port=1433,
            service="SQL Server",
            category="database",
            default_severity=(
                Severity.WARNING
            ),
        ),
        1521: SensitivePort(
            port=1521,
            service="Oracle Database",
            category="database",
            default_severity=(
                Severity.WARNING
            ),
        ),
        27017: SensitivePort(
            port=27017,
            service="MongoDB",
            category="database",
            default_severity=(
                Severity.WARNING
            ),
        ),
        6379: SensitivePort(
            port=6379,
            service="Redis",
            category="database",
            default_severity=(
                Severity.WARNING
            ),
        ),
        9200: SensitivePort(
            port=9200,
            service="Elasticsearch HTTP",
            category="database",
            default_severity=(
                Severity.WARNING
            ),
        ),
    }
)


# ---------------------------------------------------------------------------
# Security configuration
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NetworkSecurityPolicy:
    """
    OSHA network posture policy.

    Port lists and range thresholds are configurable and do not represent a
    claim that exposure automatically means compromise.
    """

    sensitive_ports: Mapping[
        int,
        SensitivePort,
    ] = field(
        default_factory=lambda: DEFAULT_SENSITIVE_PORTS
    )

    broad_port_range_size: int = 1000

    flag_public_interfaces: bool = True

    flag_public_load_balancers: bool = False

    flag_internet_egress: bool = False

    flag_disabled_rules: bool = False

    flag_explicit_denies: bool = False

    flag_unattached_security_groups: bool = False

    public_interface_without_security_group_severity: Severity = (
        Severity.ERROR
    )

    internet_ingress_severity: Severity = (
        Severity.WARNING
    )

    any_protocol_ingress_severity: Severity = (
        Severity.ERROR
    )

    broad_port_range_severity: Severity = (
        Severity.WARNING
    )

    def __post_init__(self) -> None:
        if self.broad_port_range_size <= 0:
            raise ValueError(
                "broad_port_range_size must "
                "be greater than zero"
            )

        object.__setattr__(
            self,
            "sensitive_ports",
            MappingProxyType(
                dict(
                    self.sensitive_ports
                )
            ),
        )


# ---------------------------------------------------------------------------
# Rule exposure analysis
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class RuleExposure:
    """Analysis of one normalized network security rule."""

    rule: NetworkSecurityRule

    exposure: ExposureScope

    internet_exposed: bool

    sensitive_ports: tuple[
        SensitivePort,
        ...
    ]

    port_range_size: int | None

    reasons: tuple[str, ...]

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "sensitive_ports",
            tuple(
                self.sensitive_ports
            ),
        )

        object.__setattr__(
            self,
            "reasons",
            tuple(
                self.reasons
            ),
        )


# ---------------------------------------------------------------------------
# Security report
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NetworkSecurityReport:
    """Complete network security posture result."""

    findings: tuple[
        SecurityFinding,
        ...
    ]

    evaluated_at: datetime

    resources_evaluated: int

    rules_evaluated: int

    public_interfaces: int

    internet_ingress_rules: int

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "findings",
            tuple(
                self.findings
            ),
        )

        object.__setattr__(
            self,
            "evaluated_at",
            _as_utc(
                "evaluated_at",
                self.evaluated_at,
            ),
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

        for name in (
            "resources_evaluated",
            "rules_evaluated",
            "public_interfaces",
            "internet_ingress_rules",
        ):
            if getattr(
                self,
                name,
            ) < 0:
                raise ValueError(
                    f"{name} must not "
                    "be negative"
                )

    def __len__(
        self,
    ) -> int:
        return len(
            self.findings
        )

    def by_severity(
        self,
        severity: Severity,
    ) -> tuple[
        SecurityFinding,
        ...
    ]:
        """Return findings matching severity."""

        return tuple(
            finding
            for finding
            in self.findings
            if finding.severity
            == severity
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return API/dashboard-friendly security summary."""

        severities = Counter(
            finding.severity.value
            for finding
            in self.findings
        )

        types = Counter(
            finding.finding_type
            for finding
            in self.findings
        )

        affected_resources = {
            finding.resource.resource_id
            for finding
            in self.findings
        }

        return {
            "finding_count": (
                len(
                    self.findings
                )
            ),
            "affected_resource_count": (
                len(
                    affected_resources
                )
            ),
            "resources_evaluated": (
                self.resources_evaluated
            ),
            "rules_evaluated": (
                self.rules_evaluated
            ),
            "public_interfaces": (
                self.public_interfaces
            ),
            "internet_ingress_rules": (
                self.internet_ingress_rules
            ),
            "by_severity": dict(
                sorted(
                    severities.items()
                )
            ),
            "by_type": dict(
                sorted(
                    types.items()
                )
            ),
            "evaluated_at": (
                self.evaluated_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Analyzer
# ---------------------------------------------------------------------------

class NetworkSecurityAnalyzer:
    """Analyze normalized cloud network security posture."""

    __slots__ = (
        "_policy",
    )

    def __init__(
        self,
        *,
        policy: NetworkSecurityPolicy | None = None,
    ) -> None:
        self._policy = (
            policy
            or NetworkSecurityPolicy()
        )

    @property
    def policy(
        self,
    ) -> NetworkSecurityPolicy:
        """Return active posture policy."""

        return self._policy

    # ------------------------------------------------------------------
    # Full inventory analysis
    # ------------------------------------------------------------------

    def analyze(
        self,
        inventory: NetworkInventory,
        *,
        evaluated_at: datetime | None = None,
    ) -> NetworkSecurityReport:
        """Analyze network security posture."""

        now = (
            _as_utc(
                "evaluated_at",
                evaluated_at,
            )
            if evaluated_at is not None
            else utc_now()
        )

        findings: list[
            SecurityFinding
        ] = []

        rules_evaluated = 0

        internet_ingress_rules = 0

        for group in (
            inventory.security_groups
        ):
            (
                group_findings,
                group_rules,
                group_internet_rules,
            ) = self._analyze_security_group(
                group,
            )

            findings.extend(
                group_findings
            )

            rules_evaluated += (
                group_rules
            )

            internet_ingress_rules += (
                group_internet_rules
            )

        for firewall in (
            inventory.firewalls
        ):
            (
                firewall_findings,
                firewall_rules,
                firewall_internet_rules,
            ) = self._analyze_firewall(
                firewall
            )

            findings.extend(
                firewall_findings
            )

            rules_evaluated += (
                firewall_rules
            )

            internet_ingress_rules += (
                firewall_internet_rules
            )

        public_interfaces = 0

        for interface in (
            inventory.interfaces
        ):
            if interface.public_ips:
                public_interfaces += 1

            findings.extend(
                self._analyze_interface(
                    interface
                )
            )

        if (
            self._policy.flag_public_load_balancers
        ):
            for load_balancer in (
                inventory.load_balancers
            ):
                if load_balancer.public:
                    findings.append(
                        SecurityFinding(
                            resource=(
                                load_balancer.resource.ref
                            ),
                            finding_type=(
                                NetworkSecurityFindingType.PUBLIC_LOAD_BALANCER.value
                            ),
                            title=(
                                "Public load balancer"
                            ),
                            severity=(
                                Severity.INFO
                            ),
                            status="open",
                            description=(
                                "The load balancer is "
                                "configured as public."
                            ),
                            remediation=(
                                "Confirm that public "
                                "exposure is required "
                                "for this workload."
                            ),
                            first_seen_at=now,
                            last_seen_at=now,
                            attributes={
                                "network.public": True,
                            },
                        )
                    )

        if (
            self._policy.flag_unattached_security_groups
        ):
            findings.extend(
                self._find_unattached_security_groups(
                    inventory,
                    now,
                )
            )

        findings.extend(
            self._find_redundant_group_rules(
                inventory,
                now,
            )
        )

        deduplicated = (
            self._deduplicate_findings(
                findings
            )
        )

        resources_evaluated = (
            len(
                inventory.resources
            )
        )

        return NetworkSecurityReport(
            findings=tuple(
                sorted(
                    deduplicated,
                    key=lambda finding: (
                        finding.severity.value,
                        finding.resource.resource_id,
                        finding.finding_type,
                        finding.title,
                    ),
                )
            ),
            evaluated_at=now,
            resources_evaluated=(
                resources_evaluated
            ),
            rules_evaluated=(
                rules_evaluated
            ),
            public_interfaces=(
                public_interfaces
            ),
            internet_ingress_rules=(
                internet_ingress_rules
            ),
            metadata={
                "security_group_count": (
                    len(
                        inventory.security_groups
                    )
                ),
                "firewall_count": (
                    len(
                        inventory.firewalls
                    )
                ),
            },
        )

    # ------------------------------------------------------------------
    # Rule analysis
    # ------------------------------------------------------------------

    def analyze_rule(
        self,
        rule: NetworkSecurityRule,
    ) -> RuleExposure:
        """Determine exposure properties of a rule."""

        reasons: list[
            str
        ] = []

        internet_exposed = (
            self._internet_source(
                rule
            )
            and rule.enabled
            and rule.action
            == RuleAction.ALLOW
            and rule.direction
            in {
                TrafficDirection.INGRESS,
                TrafficDirection.BOTH,
            }
        )

        if internet_exposed:
            exposure = (
                ExposureScope.INTERNET
            )

            reasons.append(
                "allow rule accepts ingress "
                "from an Internet-wide CIDR"
            )

        elif (
            rule.source_cidrs
            and all(
                self._private_cidr(
                    cidr
                )
                for cidr
                in rule.source_cidrs
            )
        ):
            exposure = (
                ExposureScope.PRIVATE
            )

        elif rule.source_cidrs:
            exposure = (
                ExposureScope.RESTRICTED_PUBLIC
            )

        else:
            exposure = (
                ExposureScope.UNKNOWN
            )

        sensitive_ports = (
            self._sensitive_ports_for_rule(
                rule
            )
        )

        if sensitive_ports:
            reasons.append(
                "rule includes one or more "
                "review-sensitive service ports"
            )

        port_range_size = (
            self._port_range_size(
                rule
            )
        )

        if (
            port_range_size is not None
            and port_range_size
            >= self._policy.broad_port_range_size
        ):
            reasons.append(
                "rule covers a broad port range"
            )

        return RuleExposure(
            rule=rule,
            exposure=exposure,
            internet_exposed=(
                internet_exposed
            ),
            sensitive_ports=(
                sensitive_ports
            ),
            port_range_size=(
                port_range_size
            ),
            reasons=tuple(
                reasons
            ),
        )

    # ------------------------------------------------------------------
    # Security group analysis
    # ------------------------------------------------------------------

    def _analyze_security_group(
        self,
        group: NetworkSecurityGroup,
    ) -> tuple[
        list[SecurityFinding],
        int,
        int,
    ]:
        findings: list[
            SecurityFinding
        ] = []

        internet_ingress = 0

        now = utc_now()

        for rule in group.rules:
            analysis = (
                self.analyze_rule(
                    rule
                )
            )

            if analysis.internet_exposed:
                internet_ingress += 1

                findings.append(
                    self._rule_finding(
                        group.resource.ref,
                        rule,
                        finding_type=(
                            NetworkSecurityFindingType.INTERNET_INGRESS
                        ),
                        title=(
                            "Internet-accessible "
                            "ingress rule"
                        ),
                        severity=(
                            self._policy.internet_ingress_severity
                        ),
                        description=(
                            "The normalized security "
                            "rule allows ingress from "
                            "an Internet-wide CIDR."
                        ),
                        remediation=(
                            "Confirm that Internet "
                            "exposure is intended and "
                            "restrict the source CIDR "
                            "and ports where practical."
                        ),
                        now=now,
                    )
                )

            if (
                analysis.internet_exposed
                and rule.protocol.value
                == "any"
            ):
                findings.append(
                    self._rule_finding(
                        group.resource.ref,
                        rule,
                        finding_type=(
                            NetworkSecurityFindingType.ANY_PROTOCOL_INGRESS
                        ),
                        title=(
                            "Internet ingress allows "
                            "any protocol"
                        ),
                        severity=(
                            self._policy.any_protocol_ingress_severity
                        ),
                        description=(
                            "The rule allows Internet "
                            "ingress without restricting "
                            "traffic to a specific "
                            "protocol."
                        ),
                        remediation=(
                            "Restrict the rule to the "
                            "protocols required by the "
                            "workload."
                        ),
                        now=now,
                    )
                )

            if (
                analysis.internet_exposed
                and analysis.port_range_size
                is not None
                and analysis.port_range_size
                >= self._policy.broad_port_range_size
            ):
                findings.append(
                    self._rule_finding(
                        group.resource.ref,
                        rule,
                        finding_type=(
                            NetworkSecurityFindingType.BROAD_PORT_RANGE
                        ),
                        title=(
                            "Broad Internet-accessible "
                            "port range"
                        ),
                        severity=(
                            self._policy.broad_port_range_severity
                        ),
                        description=(
                            "The rule exposes a broad "
                            "range of ports to an "
                            "Internet-wide source."
                        ),
                        remediation=(
                            "Restrict the port range "
                            "to the minimum ports "
                            "required."
                        ),
                        now=now,
                    )
                )

            if analysis.internet_exposed:
                findings.extend(
                    self._sensitive_port_findings(
                        resource=(
                            group.resource.ref
                        ),
                        rule=rule,
                        sensitive_ports=(
                            analysis.sensitive_ports
                        ),
                        now=now,
                    )
                )

            if (
                self._policy.flag_disabled_rules
                and not rule.enabled
            ):
                findings.append(
                    self._rule_finding(
                        group.resource.ref,
                        rule,
                        finding_type=(
                            NetworkSecurityFindingType.DISABLED_RULE
                        ),
                        title=(
                            "Disabled security rule"
                        ),
                        severity=(
                            Severity.INFO
                        ),
                        description=(
                            "A disabled rule remains "
                            "present in the normalized "
                            "security configuration."
                        ),
                        remediation=(
                            "Remove obsolete rules if "
                            "they are no longer needed."
                        ),
                        now=now,
                    )
                )

            if (
                self._policy.flag_explicit_denies
                and rule.action
                in {
                    RuleAction.DENY,
                    RuleAction.REJECT,
                }
            ):
                findings.append(
                    self._rule_finding(
                        group.resource.ref,
                        rule,
                        finding_type=(
                            NetworkSecurityFindingType.EXPLICIT_DENY
                        ),
                        title=(
                            "Explicit network deny rule"
                        ),
                        severity=(
                            Severity.INFO
                        ),
                        description=(
                            "The security policy "
                            "contains an explicit "
                            "deny or reject rule."
                        ),
                        remediation=(
                            "Review the rule as part "
                            "of normal network policy "
                            "maintenance."
                        ),
                        now=now,
                    )
                )

            if (
                self._policy.flag_internet_egress
                and self._internet_destination(
                    rule
                )
                and rule.enabled
                and rule.action
                == RuleAction.ALLOW
                and rule.direction
                in {
                    TrafficDirection.EGRESS,
                    TrafficDirection.BOTH,
                }
            ):
                findings.append(
                    self._rule_finding(
                        group.resource.ref,
                        rule,
                        finding_type=(
                            NetworkSecurityFindingType.INTERNET_EGRESS
                        ),
                        title=(
                            "Unrestricted Internet "
                            "egress rule"
                        ),
                        severity=(
                            Severity.INFO
                        ),
                        description=(
                            "The rule allows egress "
                            "to an Internet-wide CIDR."
                        ),
                        remediation=(
                            "Confirm unrestricted "
                            "egress is intended for "
                            "this workload."
                        ),
                        now=now,
                    )
                )

        return (
            findings,
            len(
                group.rules
            ),
            internet_ingress,
        )

    # ------------------------------------------------------------------
    # Firewall analysis
    # ------------------------------------------------------------------

    def _analyze_firewall(
        self,
        firewall: NetworkFirewall,
    ) -> tuple[
        list[SecurityFinding],
        int,
        int,
    ]:
        """
        Evaluate normalized firewall rules.

        The same rule semantics are used, but findings attach to the firewall
        resource rather than a security-group resource.
        """

        pseudo_group = (
            NetworkSecurityGroup(
                resource=self._firewall_as_security_group_resource(
                    firewall
                ),
                rules=firewall.rules,
                network_id=(
                    firewall.network_id
                ),
                metadata=(
                    firewall.metadata
                ),
            )
        )

        (
            findings,
            count,
            internet_count,
        ) = self._analyze_security_group(
            pseudo_group
        )

        rebound: list[
            SecurityFinding
        ] = []

        for finding in findings:
            rebound.append(
                SecurityFinding(
                    resource=(
                        firewall.resource.ref
                    ),
                    finding_type=(
                        finding.finding_type
                    ),
                    title=finding.title,
                    severity=(
                        finding.severity
                    ),
                    status=(
                        finding.status
                    ),
                    description=(
                        finding.description
                    ),
                    remediation=(
                        finding.remediation
                    ),
                    first_seen_at=(
                        finding.first_seen_at
                    ),
                    last_seen_at=(
                        finding.last_seen_at
                    ),
                    attributes=(
                        finding.attributes
                    ),
                )
            )

        return (
            rebound,
            count,
            internet_count,
        )

    @staticmethod
    def _firewall_as_security_group_resource(
        firewall: NetworkFirewall,
    ):
        """
        Produce a compatible temporary resource for shared rule analysis.

        Only the kind differs. The temporary object is never emitted.
        """

        resource = (
            firewall.resource
        )

        from ..core.models import CloudResource, ResourceKind

        return CloudResource(
            resource_id=(
                resource.resource_id
            ),
            native_id=(
                resource.native_id
            ),
            kind=(
                ResourceKind.SECURITY_GROUP
            ),
            provider=(
                resource.provider
            ),
            platform=(
                resource.platform
            ),
            account_id=(
                resource.account_id
            ),
            name=resource.name,
            region=resource.region,
            availability_zone=(
                resource.availability_zone
            ),
            state=resource.state,
            health=(
                resource.health
            ),
            created_at=(
                resource.created_at
            ),
            updated_at=(
                resource.updated_at
            ),
            tags=resource.tags,
            labels=resource.labels,
            attributes=(
                resource.attributes
            ),
            provider_data=(
                resource.provider_data
            ),
        )

    # ------------------------------------------------------------------
    # Interface exposure
    # ------------------------------------------------------------------

    def _analyze_interface(
        self,
        interface: NetworkInterface,
    ) -> list[
        SecurityFinding
    ]:
        """Evaluate public interface posture."""

        findings: list[
            SecurityFinding
        ] = []

        public_ips = (
            interface.public_ips
        )

        if not public_ips:
            return findings

        now = utc_now()

        if (
            self._policy.flag_public_interfaces
        ):
            findings.append(
                SecurityFinding(
                    resource=(
                        interface.resource.ref
                    ),
                    finding_type=(
                        NetworkSecurityFindingType.PUBLIC_INTERFACE.value
                    ),
                    title=(
                        "Network interface has "
                        "public IP address"
                    ),
                    severity=(
                        Severity.INFO
                    ),
                    status="open",
                    description=(
                        "The network interface "
                        "has one or more normalized "
                        "public, floating, or elastic "
                        "IP addresses."
                    ),
                    remediation=(
                        "Confirm public addressing "
                        "is required and ensure "
                        "appropriate network policy "
                        "is applied."
                    ),
                    first_seen_at=now,
                    last_seen_at=now,
                    attributes={
                        "network.public_ip_count": (
                            len(
                                public_ips
                            )
                        ),
                        "network.public_ips": (
                            list(
                                public_ips
                            )
                        ),
                    },
                )
            )

        if (
            not interface.security_group_ids
        ):
            findings.append(
                SecurityFinding(
                    resource=(
                        interface.resource.ref
                    ),
                    finding_type=(
                        NetworkSecurityFindingType.PUBLIC_INTERFACE_NO_SECURITY_GROUP.value
                    ),
                    title=(
                        "Public interface has no "
                        "normalized security-group "
                        "attachment"
                    ),
                    severity=(
                        self._policy.public_interface_without_security_group_severity
                    ),
                    status="open",
                    description=(
                        "The interface has a public "
                        "address but no security-group "
                        "attachment is present in the "
                        "normalized inventory."
                    ),
                    remediation=(
                        "Verify whether protection is "
                        "provided by another firewall "
                        "layer or attach an appropriate "
                        "network security policy."
                    ),
                    first_seen_at=now,
                    last_seen_at=now,
                    attributes={
                        "network.public_ip_count": (
                            len(
                                public_ips
                            )
                        ),
                    },
                )
            )

        return findings

    # ------------------------------------------------------------------
    # Sensitive port findings
    # ------------------------------------------------------------------

    def _sensitive_port_findings(
        self,
        *,
        resource,
        rule: NetworkSecurityRule,
        sensitive_ports: Sequence[
            SensitivePort
        ],
        now: datetime,
    ) -> list[
        SecurityFinding
    ]:
        """Create findings for review-sensitive public ports."""

        findings: list[
            SecurityFinding
        ] = []

        for port in sensitive_ports:
            if (
                port.category
                == "management"
            ):
                finding_type = (
                    NetworkSecurityFindingType.MANAGEMENT_PORT_EXPOSED
                )

                title = (
                    f"Public {port.service} "
                    "management exposure"
                )

            elif (
                port.category
                == "database"
            ):
                finding_type = (
                    NetworkSecurityFindingType.DATABASE_PORT_EXPOSED
                )

                title = (
                    f"Public {port.service} "
                    "database-port exposure"
                )

            else:
                continue

            findings.append(
                SecurityFinding(
                    resource=resource,
                    finding_type=(
                        finding_type.value
                    ),
                    title=title,
                    severity=(
                        port.default_severity
                    ),
                    status="open",
                    description=(
                        f"The normalized ingress "
                        f"rule exposes TCP/UDP port "
                        f"{port.port}, commonly "
                        f"associated with "
                        f"{port.service}, to an "
                        "Internet-wide source."
                    ),
                    remediation=(
                        "Restrict access to trusted "
                        "source networks, private "
                        "connectivity, a bastion/VPN, "
                        "or another appropriate "
                        "access path where possible."
                    ),
                    first_seen_at=now,
                    last_seen_at=now,
                    attributes={
                        "network.rule.id": (
                            rule.rule_id
                        ),
                        "network.port": (
                            port.port
                        ),
                        "network.service": (
                            port.service
                        ),
                        "network.protocol": (
                            rule.protocol.value
                        ),
                    },
                )
            )

        return findings

    # ------------------------------------------------------------------
    # Unattached groups
    # ------------------------------------------------------------------

    def _find_unattached_security_groups(
        self,
        inventory: NetworkInventory,
        now: datetime,
    ) -> list[
        SecurityFinding
    ]:
        """Find security groups not referenced by collected interfaces."""

        attached = {
            group_id
            for interface
            in inventory.interfaces
            for group_id
            in interface.security_group_ids
        }

        findings: list[
            SecurityFinding
        ] = []

        for group in (
            inventory.security_groups
        ):
            identifiers = {
                group.resource.resource_id,
                group.resource.native_id,
            }

            if (
                identifiers
                & attached
            ):
                continue

            findings.append(
                SecurityFinding(
                    resource=(
                        group.resource.ref
                    ),
                    finding_type=(
                        NetworkSecurityFindingType.SECURITY_GROUP_NOT_ATTACHED.value
                    ),
                    title=(
                        "Security group is not "
                        "attached to a collected "
                        "network interface"
                    ),
                    severity=(
                        Severity.INFO
                    ),
                    status="open",
                    description=(
                        "No collected network "
                        "interface currently references "
                        "this security group."
                    ),
                    remediation=(
                        "Confirm whether the policy is "
                        "still required or attached to "
                        "resources outside the current "
                        "collection scope."
                    ),
                    first_seen_at=now,
                    last_seen_at=now,
                )
            )

        return findings

    # ------------------------------------------------------------------
    # Redundant rules
    # ------------------------------------------------------------------

    def _find_redundant_group_rules(
        self,
        inventory: NetworkInventory,
        now: datetime,
    ) -> list[
        SecurityFinding
    ]:
        """Find exact duplicate normalized security rules."""

        findings: list[
            SecurityFinding
        ] = []

        for group in (
            inventory.security_groups
        ):
            seen: dict[
                tuple[Any, ...],
                NetworkSecurityRule,
            ] = {}

            for rule in group.rules:
                signature = (
                    rule.direction,
                    rule.action,
                    rule.protocol,
                    tuple(
                        sorted(
                            rule.source_cidrs
                        )
                    ),
                    tuple(
                        sorted(
                            rule.destination_cidrs
                        )
                    ),
                    tuple(
                        sorted(
                            rule.source_security_group_ids
                        )
                    ),
                    tuple(
                        sorted(
                            rule.destination_security_group_ids
                        )
                    ),
                    rule.port_min,
                    rule.port_max,
                    rule.icmp_type,
                    rule.icmp_code,
                    rule.enabled,
                )

                existing = (
                    seen.get(
                        signature
                    )
                )

                if existing is None:
                    seen[
                        signature
                    ] = rule

                    continue

                findings.append(
                    SecurityFinding(
                        resource=(
                            group.resource.ref
                        ),
                        finding_type=(
                            NetworkSecurityFindingType.REDUNDANT_RULE.value
                        ),
                        title=(
                            "Duplicate network "
                            "security rule"
                        ),
                        severity=(
                            Severity.INFO
                        ),
                        status="open",
                        description=(
                            "Two normalized rules "
                            "have equivalent traffic "
                            "matching and action fields."
                        ),
                        remediation=(
                            "Review duplicate rules "
                            "and remove redundant "
                            "configuration if it is "
                            "not required."
                        ),
                        first_seen_at=now,
                        last_seen_at=now,
                        attributes={
                            "network.rule.id": (
                                rule.rule_id
                            ),
                            "network.rule.duplicate_of": (
                                existing.rule_id
                            ),
                        },
                    )
                )

        return findings

    # ------------------------------------------------------------------
    # Rule utilities
    # ------------------------------------------------------------------

    @staticmethod
    def _internet_source(
        rule: NetworkSecurityRule,
    ) -> bool:
        """Return whether source CIDRs include the entire Internet."""

        return any(
            cidr
            in {
                "0.0.0.0/0",
                "::/0",
            }
            for cidr
            in rule.source_cidrs
        )

    @staticmethod
    def _internet_destination(
        rule: NetworkSecurityRule,
    ) -> bool:
        """Return whether destination CIDRs include the entire Internet."""

        return any(
            cidr
            in {
                "0.0.0.0/0",
                "::/0",
            }
            for cidr
            in rule.destination_cidrs
        )

    @staticmethod
    def _private_cidr(
        cidr: str,
    ) -> bool:
        """Return whether network CIDR is private."""

        network = ipaddress.ip_network(
            cidr,
            strict=False,
        )

        return network.is_private

    def _sensitive_ports_for_rule(
        self,
        rule: NetworkSecurityRule,
    ) -> tuple[
        SensitivePort,
        ...
    ]:
        """
        Return configured review-sensitive ports included by the rule.

        Rules without a port range are treated as matching all ports only
        when their protocol is TCP, UDP, or any.
        """

        if rule.protocol.value not in {
            "tcp",
            "udp",
            "any",
        }:
            return ()

        if (
            rule.port_min is None
            and rule.port_max is None
        ):
            return tuple(
                self._policy.sensitive_ports.values()
            )

        minimum = (
            rule.port_min
            if rule.port_min is not None
            else 0
        )

        maximum = (
            rule.port_max
            if rule.port_max is not None
            else minimum
        )

        result = [
            port
            for port
            in self._policy.sensitive_ports.values()
            if (
                minimum
                <= port.port
                <= maximum
            )
        ]

        return tuple(
            sorted(
                result,
                key=lambda item: (
                    item.port
                ),
            )
        )

    @staticmethod
    def _port_range_size(
        rule: NetworkSecurityRule,
    ) -> int | None:
        """Return number of ports covered by a rule."""

        if rule.protocol.value not in {
            "tcp",
            "udp",
            "any",
        }:
            return None

        if (
            rule.port_min is None
            and rule.port_max is None
        ):
            return 65536

        minimum = (
            rule.port_min
            if rule.port_min is not None
            else 0
        )

        maximum = (
            rule.port_max
            if rule.port_max is not None
            else minimum
        )

        return (
            maximum
            - minimum
            + 1
        )

    # ------------------------------------------------------------------
    # Finding builder
    # ------------------------------------------------------------------

    @staticmethod
    def _rule_finding(
        resource,
        rule: NetworkSecurityRule,
        *,
        finding_type: NetworkSecurityFindingType,
        title: str,
        severity: Severity,
        description: str,
        remediation: str,
        now: datetime,
    ) -> SecurityFinding:
        """Create a security finding for a normalized rule."""

        return SecurityFinding(
            resource=resource,
            finding_type=(
                finding_type.value
            ),
            title=title,
            severity=severity,
            status="open",
            description=description,
            remediation=remediation,
            first_seen_at=now,
            last_seen_at=now,
            attributes={
                "network.rule.id": (
                    rule.rule_id
                ),
                "network.rule.direction": (
                    rule.direction.value
                ),
                "network.rule.action": (
                    rule.action.value
                ),
                "network.rule.protocol": (
                    rule.protocol.value
                ),
                "network.rule.port_min": (
                    rule.port_min
                ),
                "network.rule.port_max": (
                    rule.port_max
                ),
                "network.rule.source_cidrs": (
                    list(
                        rule.source_cidrs
                    )
                ),
                "network.rule.destination_cidrs": (
                    list(
                        rule.destination_cidrs
                    )
                ),
            },
        )

    # ------------------------------------------------------------------
    # Finding deduplication
    # ------------------------------------------------------------------

    @staticmethod
    def _deduplicate_findings(
        findings: Sequence[
            SecurityFinding
        ],
    ) -> tuple[
        SecurityFinding,
        ...
    ]:
        """Deduplicate equivalent findings."""

        selected: dict[
            tuple[
                str,
                str,
                str,
            ],
            SecurityFinding,
        ] = {}

        for finding in findings:
            rule_id = str(
                finding.attributes.get(
                    "network.rule.id",
                    "",
                )
            )

            key = (
                finding.resource.resource_id,
                finding.finding_type,
                rule_id,
            )

            existing = (
                selected.get(
                    key
                )
            )

            if existing is None:
                selected[
                    key
                ] = finding

                continue

            severity_order = {
                Severity.TRACE: 0,
                Severity.DEBUG: 1,
                Severity.INFO: 2,
                Severity.NOTICE: 3,
                Severity.WARNING: 4,
                Severity.ERROR: 5,
                Severity.CRITICAL: 6,
                Severity.ALERT: 7,
                Severity.EMERGENCY: 8,
            }

            if (
                severity_order[
                    finding.severity
                ]
                > severity_order[
                    existing.severity
                ]
            ):
                selected[
                    key
                ] = finding

        return tuple(
            selected.values()
        )


# ---------------------------------------------------------------------------
# Dashboard representation
# ---------------------------------------------------------------------------

def network_security_dashboard_data(
    report: NetworkSecurityReport,
) -> dict[str, Any]:
    """Return security posture data suitable for the OSHA console."""

    return {
        "summary": (
            report.summary()
        ),
        "findings": [
            {
                "resource_id": (
                    finding.resource.resource_id
                ),
                "resource_kind": (
                    finding.resource.kind.value
                ),
                "finding_type": (
                    finding.finding_type
                ),
                "title": (
                    finding.title
                ),
                "severity": (
                    finding.severity.value
                ),
                "status": (
                    finding.status
                ),
                "description": (
                    finding.description
                ),
                "remediation": (
                    finding.remediation
                ),
                "first_seen_at": (
                    finding.first_seen_at.isoformat()
                    if finding.first_seen_at
                    else None
                ),
                "last_seen_at": (
                    finding.last_seen_at.isoformat()
                    if finding.last_seen_at
                    else None
                ),
                "attributes": dict(
                    finding.attributes
                ),
            }
            for finding
            in report.findings
        ],
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "DEFAULT_SENSITIVE_PORTS",
    "ExposureScope",
    "NetworkSecurityAnalyzer",
    "NetworkSecurityFindingType",
    "NetworkSecurityPolicy",
    "NetworkSecurityReport",
    "RuleExposure",
    "SensitivePort",
    "network_security_dashboard_data",
]
