from fastapi.testclient import TestClient

from src.api.errors import ServiceUnavailableAPIError
from src.api.schema import (
    KubernetesTopologyResponse,
    KubernetesTopologySummaryResponse,
)
from src.collectors.kub.server import create_app


def _topology() -> KubernetesTopologyResponse:
    return KubernetesTopologyResponse(
        cluster_name="test-cluster",
        summary=KubernetesTopologySummaryResponse(
            namespaces=0,
            nodes=0,
            pods=0,
            deployments=0,
            services=0,
            ingresses=0,
        ),
    )


class StubTopologyService:
    def __init__(self, *, error: Exception | None = None) -> None:
        self.error = error
        self.arguments: dict[str, object] | None = None

    def get_topology(
        self,
        *,
        limit: int,
        namespace: str | None,
    ) -> KubernetesTopologyResponse:
        self.arguments = {"limit": limit, "namespace": namespace}
        if self.error is not None:
            raise self.error
        return _topology()


def test_topology_route_delegates_filters_to_service() -> None:
    service = StubTopologyService()

    with TestClient(create_app(service)) as client:
        response = client.get(
            "/api/v1/kubernetes/topology?limit=5&namespace=payments",
        )

    assert response.status_code == 200
    assert response.json()["cluster_name"] == "test-cluster"
    assert service.arguments == {"limit": 5, "namespace": "payments"}


def test_topology_route_translates_service_unavailable() -> None:
    service = StubTopologyService(
        error=ServiceUnavailableAPIError("inventory unavailable"),
    )

    with TestClient(create_app(service)) as client:
        response = client.get("/api/v1/kubernetes/topology")

    assert response.status_code == 503
    assert response.json()["detail"] == "inventory unavailable"
