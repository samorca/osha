from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.api.routes.kubernetes import (
    get_kubernetes_topology_service,
    router,
)
from src.api.services.kubernetes_topology import build_kubernetes_topology


def test_kubernetes_topology_route_passes_namespace_and_limit():
    class StubService:
        namespace = None
        limit = None

        def get_topology(self, *, limit, namespace):
            self.limit = limit
            self.namespace = namespace
            return build_kubernetes_topology(
                cluster_name="test-cluster",
                available_namespaces=["apps"],
                namespaces=[{"metadata": {"name": "apps"}}],
                nodes=[],
                pods=[],
                deployments=[],
                services=[],
                ingresses=[],
                limit=limit,
            )

    service = StubService()
    app = FastAPI()
    app.include_router(router, prefix="/api/v1")
    app.dependency_overrides[get_kubernetes_topology_service] = lambda: service

    with TestClient(app) as client:
        response = client.get(
            "/api/v1/kubernetes/topology",
            params={"namespace": "apps", "limit": 25},
        )

    assert response.status_code == 200
    assert service.namespace == "apps"
    assert service.limit == 25
    assert response.json()["available_namespaces"] == ["apps"]


def test_build_kubernetes_topology_maps_observed_resources_and_relationships():
    response = build_kubernetes_topology(
        cluster_name="test-cluster",
        available_namespaces=["apps"],
        namespaces=[
            {
                "metadata": {
                    "name": "apps",
                    "annotations": {"sensitive": "never return"},
                },
                "status": {"phase": "Active"},
            }
        ],
        nodes=[
            {
                "metadata": {"name": "worker-1"},
                "status": {
                    "conditions": [{"type": "Ready", "status": "True"}],
                },
            }
        ],
        deployments=[
            {
                "metadata": {"name": "web", "namespace": "apps"},
                "spec": {
                    "replicas": 1,
                    "selector": {"matchLabels": {"app": "web"}},
                },
                "status": {"availableReplicas": 1},
            }
        ],
        pods=[
            {
                "metadata": {
                    "name": "web-1",
                    "namespace": "apps",
                    "labels": {"app": "web"},
                },
                "spec": {"nodeName": "worker-1"},
                "status": {
                    "phase": "Running",
                    "containerStatuses": [{"ready": True}],
                },
            }
        ],
        services=[
            {
                "metadata": {"name": "web", "namespace": "apps"},
                "spec": {
                    "type": "ClusterIP",
                    "selector": {"app": "web"},
                },
            }
        ],
        ingresses=[
            {
                "metadata": {"name": "web", "namespace": "apps"},
                "spec": {
                    "rules": [
                        {
                            "http": {
                                "paths": [
                                    {
                                        "backend": {
                                            "service": {"name": "web"},
                                        }
                                    }
                                ]
                            }
                        }
                    ]
                },
            }
        ],
    )

    nodes = {node.id: node for node in response.nodes}
    relationships = {
        (edge.source, edge.target, edge.relationship) for edge in response.edges
    }

    assert nodes["node:worker-1"].status == "healthy"
    assert nodes["namespace:apps"].status == "healthy"
    assert nodes["pod:apps/web-1"].status == "healthy"
    assert ("pod:apps/web-1", "node:worker-1", "runs on") in relationships
    assert ("deployment:apps/web", "pod:apps/web-1", "selects") in relationships
    assert ("service:apps/web", "pod:apps/web-1", "selects") in relationships
    assert ("ingress:apps/web", "service:apps/web", "references") in relationships
    assert all(
        "annotations" not in node.model_dump()
        and "labels" not in node.model_dump()
        for node in response.nodes
    )
    assert response.summary.pods == 1
    assert not response.truncated


def test_topology_limit_keeps_edges_with_visible_endpoints_only():
    response = build_kubernetes_topology(
        cluster_name="test-cluster",
        available_namespaces=["apps"],
        namespaces=[{"metadata": {"name": "apps"}}],
        nodes=[],
        pods=[],
        deployments=[
            {
                "metadata": {"name": "web", "namespace": "apps"},
                "spec": {"replicas": 1},
                "status": {"availableReplicas": 1},
            }
        ],
        services=[],
        ingresses=[],
        limit=2,
    )

    visible_ids = {node.id for node in response.nodes}
    assert response.truncated
    assert len(response.nodes) == 2
    assert all(
        edge.source in visible_ids and edge.target in visible_ids
        for edge in response.edges
    )
