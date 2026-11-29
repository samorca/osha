"""
Server-approved defaults for OSHA Advanced Settings.

These defaults initialize the Advanced Settings document for
a tenant that does not yet have one.

Security posture is intentionally conservative:

- fail closed
- do not capture request bodies
- do not capture response bodies
- use standard telemetry
- keep maintenance mode disabled
- keep background processing enabled with bounded concurrency
- enable bounded caching
- expose no experimental features by default

Deployment secrets and infrastructure credentials never
belong in this document.
"""

from __future__ import annotations

from .schemas import AdvancedSettings


# ============================================================
# Namespace
# ============================================================

ADVANCED_SETTINGS_NAMESPACE = "advanced"


# ============================================================
# Default Advanced Settings
# ============================================================

DEFAULT_ADVANCED_SETTINGS = AdvancedSettings(
    # --------------------------------------------------------
    # Diagnostics
    # --------------------------------------------------------

    diagnostics={
        "log_level":
            "info",

        "telemetry_mode":
            "standard",

        "include_request_ids":
            True,

        "include_correlation_ids":
            True,

        "include_timing_metadata":
            True,

        "capture_request_bodies":
            False,

        "capture_response_bodies":
            False,

        "diagnostic_retention_days":
            30,
    },

    # --------------------------------------------------------
    # Cache
    # --------------------------------------------------------

    cache={
        "mode":
            "enabled",

        "default_ttl_seconds":
            300,

        "settings_cache_ttl_seconds":
            60,

        "stale_while_revalidate_seconds":
            30,
    },

    # --------------------------------------------------------
    # Background Jobs
    # --------------------------------------------------------

    background_jobs={
        "mode":
            "enabled",

        "worker_concurrency":
            4,

        "maximum_retries":
            5,

        "retry_base_delay_seconds":
            5,

        "retry_maximum_delay_seconds":
            300,

        "job_timeout_seconds":
            900,
    },

    # --------------------------------------------------------
    # Resilience
    # --------------------------------------------------------

    resilience={
        "failure_mode":
            "fail-closed",

        "circuit_breaker_enabled":
            True,

        "circuit_breaker_failure_threshold":
            5,

        "circuit_breaker_recovery_seconds":
            60,

        "dependency_timeout_seconds":
            15,

        "health_check_interval_seconds":
            30,
    },

    # --------------------------------------------------------
    # Maintenance
    # --------------------------------------------------------

    maintenance={
        "mode":
            "normal",

        "message":
            None,

        "allow_read_only_access":
            True,

        "allow_health_endpoints":
            True,

        "allow_background_jobs":
            False,
    },

    # --------------------------------------------------------
    # Feature Flags
    # --------------------------------------------------------

    #
    # Empty by default.
    #
    # The service layer will validate any configured feature
    # against the backend-owned feature catalog before it can
    # become authoritative.
    #
    features=[],
)
