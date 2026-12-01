from __future__ import annotations

import os
from typing import Annotated, Optional

import uvicorn
from fastapi import FastAPI, HTTPException, Query, Request

from src.api.errors import APIException
from src.api.schema import KubernetesTopologyResponse
from src.api.services.kubernetes_topology import KubernetesTopologyService


def create_app(
    topology_service: Optional[KubernetesTopologyService] = None,
) -> FastAPI:
    app = FastAPI(
        title="OSHA Kubernetes Collector",
    )
    app.state.topology_service = (
        topology_service or KubernetesTopologyService()
    )

    @app.get("/health/live")
    def live() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/health/ready")
    def ready() -> dict[str, str]:
        return {"status": "ready"}

    @app.get(
        "/api/v1/kubernetes/topology",
        response_model=KubernetesTopologyResponse,
    )
    def topology(
        request: Request,
        limit: Annotated[int, Query(ge=1, le=1000)] = 1000,
        namespace: Annotated[Optional[str], Query(max_length=253)] = None,
    ) -> KubernetesTopologyResponse:
        try:
            return request.app.state.topology_service.get_topology(
                limit=limit,
                namespace=namespace,
            )
        except APIException as exc:
            raise HTTPException(
                status_code=exc.status_code,
                detail=exc.public_message,
            ) from exc

    return app


def main() -> None:
    uvicorn.run(
        create_app(),
        host=os.getenv("OSHA_KUBERNETES_COLLECTOR_HOST", "0.0.0.0"),
        port=int(os.getenv("OSHA_KUBERNETES_COLLECTOR_PORT", "8090")),
        log_level=os.getenv("OSHA_API_LOG_LEVEL", "info"),
    )


if __name__ == "__main__":
    main()
