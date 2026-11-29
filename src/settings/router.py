"""Root router for the OSHA Settings API."""

from fastapi import APIRouter

from .advanced.router import router as advanced_router
from .api_clients.router import router as api_clients_router
from .data.router import router as data_router
from .general.router import router as general_router
from .notifications.router import router as notifications_router
from .organization.router import router as organization_router
from .webhooks.router import router as webhooks_router


router = APIRouter(tags=["Settings"])

router.include_router(general_router)
router.include_router(organization_router)
router.include_router(notifications_router)
router.include_router(data_router)
router.include_router(api_clients_router)
router.include_router(webhooks_router)
router.include_router(advanced_router)