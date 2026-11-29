"""Authentication dependency boundary for the OSHA API.

The in-house identity provider is still under development. Until it
provides a verified principal, protected APIs must fail closed.
"""

from typing import NoReturn

from fastapi import HTTPException, status


def get_current_principal() -> NoReturn:
    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="OSHA identity service is not configured.",
    )


__all__ = ["get_current_principal"]
