from __future__ import annotations

from typing import Annotated, Optional

from fastapi import APIRouter, Depends, Query, Request

from src.api.routes import typed_service
from src.api.services.kubernetes_topology import (
    KUBERNETES_TOPOLOGY_SERVICE_NAME,
    MAX_TOPOLOGY_NODES,
    KubernetesTopologyService,
)
from src.api.schema import KubernetesTopologyResponse


router = APIRouter(prefix="/kubernetes", tags=["Kubernetes"])


def get_kubernetes_topology_service(
    request: Request,
) -> KubernetesTopologyService:
    return typed_service(request, KUBERNETES_TOPOLOGY_SERVICE_NAME)


KubernetesTopologyServiceDependency = Annotated[
    KubernetesTopologyService,
    Depends(get_kubernetes_topology_service),
]


@router.get(
    "/topology",
    response_model=KubernetesTopologyResponse,
    summary="Discover cluster-wide Kubernetes topology",
    operation_id="get_kubernetes_topology",
)
def get_kubernetes_topology(
    service: KubernetesTopologyServiceDependency,
    limit: Annotated[
        int,
        Query(ge=1, le=MAX_TOPOLOGY_NODES),
    ] = MAX_TOPOLOGY_NODES,
    namespace: Annotated[
        Optional[str],
        Query(max_length=253),
    ] = None,
) -> KubernetesTopologyResponse:
    return service.get_topology(limit=limit, namespace=namespace)


__all__ = [
    "router",
    "get_kubernetes_topology_service",
    "get_kubernetes_topology",
]
