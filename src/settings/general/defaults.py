"""
Server-approved defaults for OSHA General Settings.

These defaults are used when a tenant's General Settings
document is initialized for the first time.

Important:

- These are backend-controlled defaults.
- They are validated by GeneralSettings at import time.
- Tenant-specific saved configuration belongs in PostgreSQL.
- Environment-specific secrets do not belong here.
"""

from __future__ import annotations

from .schemas import GeneralSettings


# ============================================================
# Default General Settings
# ============================================================

DEFAULT_GENERAL_SETTINGS = GeneralSettings(
    console_name="OSHA Console",
    environment_label="Production",
    support_email=None,
    time_zone="UTC",
    locale="en-US",
    date_format="locale",
    time_format="locale",
    theme="system",
    density="comfortable",
    landing_page="overview",
    reduced_motion=False,
    default_environment="production",
    default_region="",
    table_page_size=25,
    refresh_interval_seconds=60,
    relative_timestamps=True,
)


# ============================================================
# Namespace
# ============================================================

GENERAL_SETTINGS_NAMESPACE = "general"
