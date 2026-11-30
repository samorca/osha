"""
Identity and access subsystem for the OSHA cloud collector.

The identity package provides provider-neutral modeling and analysis for:

- identity discovery
- users and workload identities
- groups and roles
- policies and permissions
- credentials and MFA posture
- role and policy assignments
- trust and federation
- effective access analysis
- identity-security posture
- authentication and access activity
- posture/activity correlation

Primary modules:

    discovery.py
        Passive classification of provider-native identity resources.

    inventory.py
        Canonical identity principals, policies, credentials, assignments,
        memberships, and trust relationships.

    access.py
        Normalized effective-access analysis with direct/inherited policy
        expansion and explicit-deny handling.

    posture.py
        Identity hygiene, credential, privilege, ownership, policy, and trust
        posture evaluation.

    activity.py
        Normalized authentication, authorization, credential-use, and identity
        administration activity.

    correlation.py
        Evidence-based correlation of identity posture with observed activity.

Security boundary:

The identity subsystem may retain identifiers and safe credential metadata,
but must never retain passwords, private keys, secret access keys, client
secrets, bearer tokens, refresh tokens, session tokens, authentication
cookies, MFA seeds, or recovery codes.
"""

from __future__ import annotations


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

from .discovery import (
    IDENTITY_DEFINITIONS,
    IdentityDefinition,
    IdentityDetector,
    IdentityDiscovery,
    IdentityDiscoveryConfig,
    IdentityDiscoveryEvidence,
    IdentityDiscoveryHint,
    IdentityDiscoveryInventory,
    IdentityDiscoveryKind,
    IdentityDiscoveryResult,
    IdentityDiscoverySource,
    identity_discovery_dashboard_data,
)


# ---------------------------------------------------------------------------
# Inventory
# ---------------------------------------------------------------------------

from .inventory import (
    AccessPolicy,
    AssignmentType,
    CredentialType,
    GroupMembership,
    IdentityCredential,
    IdentityInventory,
    IdentityInventoryBuilder,
    IdentityInventoryIndex,
    IdentityLifecycleState,
    IdentityOrigin,
    IdentityPrincipal,
    IdentityPrincipalType,
    IdentityTrust,
    MFAConfiguration,
    MFAMethod,
    MFAState,
    PermissionEffect,
    PermissionStatement,
    PolicyAttachment,
    PolicyType,
    RoleAssignment,
    TrustType,
    identity_dashboard_data,
    identity_relationships,
    validate_identity_inventory,
)


# ---------------------------------------------------------------------------
# Effective access
# ---------------------------------------------------------------------------

from .access import (
    AccessAnalysisPolicy,
    AccessDecision,
    AccessEvaluation,
    AccessEvidenceSource,
    AccessPathStep,
    AccessPathStepType,
    EffectivePolicy,
    IdentityAccessAnalyzer,
    PrincipalAccess,
    StatementMatch,
    access_evaluation_data,
)


# ---------------------------------------------------------------------------
# Posture
# ---------------------------------------------------------------------------

from .posture import (
    SEVERITY_ORDER,
    IdentityPostureCategory,
    IdentityPostureEvaluator,
    IdentityPostureFinding,
    IdentityPostureFindingType,
    IdentityPosturePolicy,
    IdentityPostureReport,
    IdentityPostureSeverity,
    identity_posture_dashboard_data,
)


# ---------------------------------------------------------------------------
# Activity
# ---------------------------------------------------------------------------

from .activity import (
    ActivitySourceType,
    AuthenticationMethod,
    IdentityActivity,
    IdentityActivityAnalyzer,
    IdentityActivityBatch,
    IdentityActivityBuilder,
    IdentityActivityIndex,
    IdentityActivityOutcome,
    IdentityActivityRisk,
    IdentityActivitySource,
    IdentityActivityType,
    PrincipalActivitySummary,
    identity_activity_dashboard_data,
)


# ---------------------------------------------------------------------------
# Correlation
# ---------------------------------------------------------------------------

from .correlation import (
    CORRELATION_SEVERITY_ORDER,
    IdentityCorrelation,
    IdentityCorrelationConfidence,
    IdentityCorrelationEvidence,
    IdentityCorrelationEvidenceType,
    IdentityCorrelationPolicy,
    IdentityCorrelationReport,
    IdentityCorrelationSeverity,
    IdentityCorrelationType,
    IdentityCorrelator,
    identity_correlation_dashboard_data,
)


# ---------------------------------------------------------------------------
# Public package API
# ---------------------------------------------------------------------------

__all__ = [
    # Discovery
    "IDENTITY_DEFINITIONS",
    "IdentityDefinition",
    "IdentityDetector",
    "IdentityDiscovery",
    "IdentityDiscoveryConfig",
    "IdentityDiscoveryEvidence",
    "IdentityDiscoveryHint",
    "IdentityDiscoveryInventory",
    "IdentityDiscoveryKind",
    "IdentityDiscoveryResult",
    "IdentityDiscoverySource",
    "identity_discovery_dashboard_data",

    # Inventory
    "AccessPolicy",
    "AssignmentType",
    "CredentialType",
    "GroupMembership",
    "IdentityCredential",
    "IdentityInventory",
    "IdentityInventoryBuilder",
    "IdentityInventoryIndex",
    "IdentityLifecycleState",
    "IdentityOrigin",
    "IdentityPrincipal",
    "IdentityPrincipalType",
    "IdentityTrust",
    "MFAConfiguration",
    "MFAMethod",
    "MFAState",
    "PermissionEffect",
    "PermissionStatement",
    "PolicyAttachment",
    "PolicyType",
    "RoleAssignment",
    "TrustType",
    "identity_dashboard_data",
    "identity_relationships",
    "validate_identity_inventory",

    # Effective access
    "AccessAnalysisPolicy",
    "AccessDecision",
    "AccessEvaluation",
    "AccessEvidenceSource",
    "AccessPathStep",
    "AccessPathStepType",
    "EffectivePolicy",
    "IdentityAccessAnalyzer",
    "PrincipalAccess",
    "StatementMatch",
    "access_evaluation_data",

    # Posture
    "SEVERITY_ORDER",
    "IdentityPostureCategory",
    "IdentityPostureEvaluator",
    "IdentityPostureFinding",
    "IdentityPostureFindingType",
    "IdentityPosturePolicy",
    "IdentityPostureReport",
    "IdentityPostureSeverity",
    "identity_posture_dashboard_data",

    # Activity
    "ActivitySourceType",
    "AuthenticationMethod",
    "IdentityActivity",
    "IdentityActivityAnalyzer",
    "IdentityActivityBatch",
    "IdentityActivityBuilder",
    "IdentityActivityIndex",
    "IdentityActivityOutcome",
    "IdentityActivityRisk",
    "IdentityActivitySource",
    "IdentityActivityType",
    "PrincipalActivitySummary",
    "identity_activity_dashboard_data",

    # Correlation
    "CORRELATION_SEVERITY_ORDER",
    "IdentityCorrelation",
    "IdentityCorrelationConfidence",
    "IdentityCorrelationEvidence",
    "IdentityCorrelationEvidenceType",
    "IdentityCorrelationPolicy",
    "IdentityCorrelationReport",
    "IdentityCorrelationSeverity",
    "IdentityCorrelationType",
    "IdentityCorrelator",
    "identity_correlation_dashboard_data",
]
