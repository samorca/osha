"""
Managed-service subsystem for the OSHA cloud collector.

This package provides provider-neutral modeling and analysis for managed
cloud application and platform services.

Subsystems:

    discovery.py
        Passive classification of provider-native managed services.

    inventory.py
        Canonical managed-service configuration and topology metadata.

    dependencies.py
        Cross-domain dependency graph and impact-radius analysis.

    metrics.py
        Normalized service telemetry.

    health.py
        Managed-service operational health evaluation.

    correlation.py
        Cross-domain health/dependency correlation.

    serverless.py
        Serverless function runtime, trigger, concurrency, and version
        intelligence.

    messaging.py
        Queue, topic, event bus, consumer, subscription, and dead-letter
        intelligence.

    api_gateway.py
        API gateway routes, stages, integrations, authentication, and
        performance intelligence.
"""

from __future__ import annotations


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

from .discovery import (
    SERVICE_DEFINITIONS,
    ServiceDefinition,
    ServiceDetector,
    ServiceDiscovery,
    ServiceDiscoveryConfig,
    ServiceDiscoveryEvidence,
    ServiceDiscoveryHint,
    ServiceDiscoveryInventory,
    ServiceDiscoveryResult,
    ServiceDiscoverySource,
    service_discovery_dashboard_data,
)


# ---------------------------------------------------------------------------
# Inventory
# ---------------------------------------------------------------------------

from .inventory import (
    DeliverySemantics,
    ManagedService,
    MessagingConfiguration,
    ServiceClass,
    ServiceEndpoint,
    ServiceEndpointType,
    ServiceInventory,
    ServiceInventoryBuilder,
    ServiceInventoryIndex,
    ServiceRuntime,
    ServiceScaling,
    ServiceScalingMode,
    make_service_resource,
    service_dashboard_data,
    service_relationships,
)


# ---------------------------------------------------------------------------
# Dependencies
# ---------------------------------------------------------------------------

from .dependencies import (
    DependencyEvidenceSource,
    DependencyImpactLevel,
    DependencyImpactReport,
    DependencyPath,
    DependencyResolutionState,
    ImpactedResource,
    ServiceDependency,
    ServiceDependencyAnalyzer,
    ServiceDependencyBuilder,
    ServiceDependencyGraph,
    ServiceDependencyKind,
    UnresolvedDependency,
    build_service_dependency_graph,
)


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

from .metrics import (
    SERVICE_METRIC_SPECS,
    ServiceMetricBatch,
    ServiceMetricBuilder,
    ServiceMetricCategory,
    ServiceMetricIndex,
    ServiceMetricName,
    ServiceMetricPoint,
    ServiceMetricSpec,
    ServiceMetricUnit,
    derive_cache_hit_ratio,
    derive_concurrency_utilization,
    derive_counter_rate,
    derive_error_rate,
    service_chart_series,
    validate_service_metric,
)


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

from .health import (
    HighPercentageThreshold,
    HighThreshold,
    LowPercentageThreshold,
    ServiceFleetHealth,
    ServiceHealthAssessment,
    ServiceHealthCheck,
    ServiceHealthEvaluator,
    ServiceHealthEvidence,
    ServiceHealthEvidenceSource,
    ServiceHealthPolicy,
    ServiceHealthSignal,
    service_health_dashboard_data,
)


# ---------------------------------------------------------------------------
# Serverless
# ---------------------------------------------------------------------------

from .serverless import (
    ServerlessAlias,
    ServerlessAnalyzer,
    ServerlessAssessment,
    ServerlessDestination,
    ServerlessDestinationType,
    ServerlessEventSource,
    ServerlessEventSourceType,
    ServerlessFunction,
    ServerlessInvocationMode,
    ServerlessPerformanceState,
    ServerlessPolicy,
    ServerlessTelemetry,
    ServerlessVersion,
)


# ---------------------------------------------------------------------------
# Messaging
# ---------------------------------------------------------------------------

from .messaging import (
    MessageConsumer,
    MessageProducer,
    MessagingAnalyzer,
    MessagingAssessment,
    MessagingDeliveryState,
    MessagingPolicy,
    MessagingProtectionState,
    MessagingResourceType,
    MessagingService,
    MessagingSubscription,
    MessagingTelemetry,
    SubscriptionProtocol,
    messaging_relationships,
)


# ---------------------------------------------------------------------------
# API gateway
# ---------------------------------------------------------------------------

from .api_gateway import (
    APIAuthenticationType,
    APIAuthorizer,
    APIDeployment,
    APIDomain,
    APIExposure,
    APIGateway,
    APIGatewayAnalyzer,
    APIGatewayAssessment,
    APIGatewayPolicy,
    APIGatewayTelemetry,
    APIHTTPMethod,
    APIIntegration,
    APIIntegrationType,
    APIPerformanceState,
    APIProtocol,
    APIRoute,
    APIStage,
)


# ---------------------------------------------------------------------------
# Correlation
# ---------------------------------------------------------------------------

from .correlation import (
    CorrelationConfidence,
    CorrelationPolicy,
    CorrelationType,
    CorrelatedNode,
    CorrelatedPath,
    HealthObservationBuilder,
    HealthObservationSource,
    ResourceHealthObservation,
    RootCauseCandidate,
    ServiceCorrelationReport,
    ServiceCorrelator,
    SharedDependencyCorrelation,
    health_severity,
    is_degraded,
    service_correlation_dashboard_data,
)


# ---------------------------------------------------------------------------
# Public package API
# ---------------------------------------------------------------------------

__all__ = [
    # Discovery
    "SERVICE_DEFINITIONS",
    "ServiceDefinition",
    "ServiceDetector",
    "ServiceDiscovery",
    "ServiceDiscoveryConfig",
    "ServiceDiscoveryEvidence",
    "ServiceDiscoveryHint",
    "ServiceDiscoveryInventory",
    "ServiceDiscoveryResult",
    "ServiceDiscoverySource",
    "service_discovery_dashboard_data",

    # Inventory
    "DeliverySemantics",
    "ManagedService",
    "MessagingConfiguration",
    "ServiceClass",
    "ServiceEndpoint",
    "ServiceEndpointType",
    "ServiceInventory",
    "ServiceInventoryBuilder",
    "ServiceInventoryIndex",
    "ServiceRuntime",
    "ServiceScaling",
    "ServiceScalingMode",
    "make_service_resource",
    "service_dashboard_data",
    "service_relationships",

    # Dependencies
    "DependencyEvidenceSource",
    "DependencyImpactLevel",
    "DependencyImpactReport",
    "DependencyPath",
    "DependencyResolutionState",
    "ImpactedResource",
    "ServiceDependency",
    "ServiceDependencyAnalyzer",
    "ServiceDependencyBuilder",
    "ServiceDependencyGraph",
    "ServiceDependencyKind",
    "UnresolvedDependency",
    "build_service_dependency_graph",

    # Metrics
    "SERVICE_METRIC_SPECS",
    "ServiceMetricBatch",
    "ServiceMetricBuilder",
    "ServiceMetricCategory",
    "ServiceMetricIndex",
    "ServiceMetricName",
    "ServiceMetricPoint",
    "ServiceMetricSpec",
    "ServiceMetricUnit",
    "derive_cache_hit_ratio",
    "derive_concurrency_utilization",
    "derive_counter_rate",
    "derive_error_rate",
    "service_chart_series",
    "validate_service_metric",

    # Health
    "HighPercentageThreshold",
    "HighThreshold",
    "LowPercentageThreshold",
    "ServiceFleetHealth",
    "ServiceHealthAssessment",
    "ServiceHealthCheck",
    "ServiceHealthEvaluator",
    "ServiceHealthEvidence",
    "ServiceHealthEvidenceSource",
    "ServiceHealthPolicy",
    "ServiceHealthSignal",
    "service_health_dashboard_data",

    # Serverless
    "ServerlessAlias",
    "ServerlessAnalyzer",
    "ServerlessAssessment",
    "ServerlessDestination",
    "ServerlessDestinationType",
    "ServerlessEventSource",
    "ServerlessEventSourceType",
    "ServerlessFunction",
    "ServerlessInvocationMode",
    "ServerlessPerformanceState",
    "ServerlessPolicy",
    "ServerlessTelemetry",
    "ServerlessVersion",

    # Messaging
    "MessageConsumer",
    "MessageProducer",
    "MessagingAnalyzer",
    "MessagingAssessment",
    "MessagingDeliveryState",
    "MessagingPolicy",
    "MessagingProtectionState",
    "MessagingResourceType",
    "MessagingService",
    "MessagingSubscription",
    "MessagingTelemetry",
    "SubscriptionProtocol",
    "messaging_relationships",

    # API gateway
    "APIAuthenticationType",
    "APIAuthorizer",
    "APIDeployment",
    "APIDomain",
    "APIExposure",
    "APIGateway",
    "APIGatewayAnalyzer",
    "APIGatewayAssessment",
    "APIGatewayPolicy",
    "APIGatewayTelemetry",
    "APIHTTPMethod",
    "APIIntegration",
    "APIIntegrationType",
    "APIPerformanceState",
    "APIProtocol",
    "APIRoute",
    "APIStage",

    # Correlation
    "CorrelationConfidence",
    "CorrelationPolicy",
    "CorrelationType",
    "CorrelatedNode",
    "CorrelatedPath",
    "HealthObservationBuilder",
    "HealthObservationSource",
    "ResourceHealthObservation",
    "RootCauseCandidate",
    "ServiceCorrelationReport",
    "ServiceCorrelator",
    "SharedDependencyCorrelation",
    "health_severity",
    "is_degraded",
    "service_correlation_dashboard_data",
]
