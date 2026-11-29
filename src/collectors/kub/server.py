from __future__ import annotations

import asyncio
import logging
import os
from contextlib import asynccontextmanager
from typing import Annotated, Optional

import uvicorn
from fastapi import FastAPI, HTTPException, Query, Request

from src.api.schema import KubernetesTopologyResponse
from src.collectors.kubernetes.inventory import KubernetesInventoryCollector


logger = logging.getLogger(__name__)


def create_app(
    collector: Optional[KubernetesInventoryCollector] = None,
) -> FastAPI:
    inventory_collector = collector or KubernetesInventoryCollector()
    interval = max(
        5,
        int(os.getenv("OSHA_KUBERNETES_COLLECTOR_INTERVAL_SECONDS", "30")),
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        task = asyncio.create_task(refresh_loop(inventory_collector, interval))
        try:
            yield
        finally:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
            inventory_collector.close()

    app = FastAPI(
        title="OSHA Kubernetes Collector",
        lifespan=lifespan,
    )
    app.state.inventory_collector = inventory_collector

    @app.get("/health/live")
    def live() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/health/ready")
    def ready(request: Request) -> dict[str, str]:
        if not request.app.state.inventory_collector.ready:
            raise HTTPException(status_code=503, detail="inventory refresh pending")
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
            return request.app.state.inventory_collector.get_topology(
                limit=limit,
                namespace=namespace,
            )
        except RuntimeError as exc:
            raise HTTPException(
                status_code=503,
                detail="Kubernetes inventory is not ready",
            ) from exc

    return app


async def refresh_loop(
    collector: KubernetesInventoryCollector,
    interval_seconds: int,
) -> None:
    while True:
        try:
            await asyncio.to_thread(collector.refresh)
        except Exception:
            logger.exception("Kubernetes inventory refresh failed")
        await asyncio.sleep(interval_seconds)


def main() -> None:
    uvicorn.run(
        create_app(),
        host=os.getenv("OSHA_KUBERNETES_COLLECTOR_HOST", "0.0.0.0"),
        port=int(os.getenv("OSHA_KUBERNETES_COLLECTOR_PORT", "8090")),
        log_level=os.getenv("OSHA_API_LOG_LEVEL", "info"),
    )


if __name__ == "__main__":
    main()
