from __future__ import annotations

import json
from types import SimpleNamespace

from fastapi.testclient import TestClient

from src.api.services.kubernetes_topology import (
    KubernetesTopologyService,
    build_kubernetes_topology,
)
from src.collectors.kubernetes.client import KubernetesAPIs
from src.collectors.kubernetes.config import KubernetesCollectorConfig
from src.collectors.kubernetes.inventory import (
    KubernetesInventoryCollector,
    collect_inventory,
)
from src.collectors.kubernetes.server import create_app


class FakeApiClient:
    def sanitize_for_serialization(self, resource):
        return resource

    def close(self):
        pass


class FakeResourceApi:
    def __init__(self, resources):
        self.resources = resources
        self.calls = []

    def list_resources(self, **kwargs):
        self.calls.append(kwargs)
        return SimpleNamespace(
            items=self.resources,
            metadata=SimpleNamespace(_continue=None),
        )


def _apis():
    namespace_api = FakeResourceApi(
        [{"metadata": {"name": "apps"}, "status": {"phase": "Active"}}]
    )
    node_api = FakeResourceApi(
        [
            {
                "metadata": {"name": "worker-1"},
                "status": {
                    "conditions": [{"type": "Ready", "status": "True"}],
                },
            }
        ]
    )
    pod_api = FakeResourceApi(
        [
            {
                "metadata": {
                    "name": "web-1",
                    "namespace": "apps",
                    "labels": {"app": "web"},
                    "annotations": {"sensitive": "never keep"},
                },
                "spec": {
                    "nodeName": "worker-1",
                    "containers": [{"env": [{"value": "secret"}]}],
                },
                "status": {
                    "phase": "Running",
                    "containerStatuses": [{"ready": True, "imageID": "private"}],
                },
            }
        ]
    )
    deployment_api = FakeResourceApi(
        [
            {
                "metadata": {"name": "web", "namespace": "apps"},
                "spec": {
                    "replicas": 1,
                    "selector": {"matchLabels": {"app": "web"}},
                    "template": {"spec": {"containers": [{"env": ["private"]}]}},
                },
                "status": {"availableReplicas": 1},
            }
        ]
    )
    service_api = FakeResourceApi(
        [
            {
                "metadata": {"name": "web", "namespace": "apps"},
                "spec": {"type": "ClusterIP", "selector": {"app": "web"}},
            }
        ]
    )
    ingress_api = FakeResourceApi(
        [
            {
                "metadata": {"name": "web", "namespace": "apps"},
                "spec": {
                    "tls": [{"secretName": "private"}],
                    "rules": [
                        {
                            "host": "web.internal",
                            "http": {
                                "paths": [
                                    {
                                        "backend": {
                                            "service": {
                                                "name": "web",
                                                "port": {"number": 80},
                                            }
                                        }
                                    }
                                ]
                            },
                        }
                    ],
                },
            }
        ]
    )
    return (
        KubernetesAPIs(
            api_client=FakeApiClient(),
            core=SimpleNamespace(
                list_namespace=namespace_api.list_resources,
                list_node=node_api.list_resources,
                list_pod_for_all_namespaces=pod_api.list_resources,
                list_service_for_all_namespaces=service_api.list_resources,
            ),
            apps=SimpleNamespace(
                list_deployment_for_all_namespaces=deployment_api.list_resources,
            ),
            networking=SimpleNamespace(
                list_ingress_for_all_namespaces=ingress_api.list_resources,
            ),
        ),
        (namespace_api, node_api, pod_api, deployment_api, service_api, ingress_api),
    )


def test_collect_inventory_reads_all_topology_resource_groups_and_projects_fields():
    apis, list_apis = _apis()

    inventory = collect_inventory(apis)

    assert [api.calls[0]["limit"] for api in list_apis] == [500] * 6
    assert inventory.namespaces[0]["metadata"]["name"] == "apps"
    assert inventory.nodes[0]["metadata"]["name"] == "worker-1"
    assert inventory.pods[0]["spec"]["nodeName"] == "worker-1"
    assert inventory.deployments[0]["spec"]["selector"]["matchLabels"] == {
        "app": "web"
    }
    assert inventory.services[0]["spec"]["selector"] == {"app": "web"}
    assert inventory.ingresses[0]["spec"]["rules"][0]["http"]["paths"][0][
        "backend"
    ]["service"]["name"] == "web"

    serialized = repr(inventory)
    assert "sensitive" not in serialized
    assert "private" not in serialized
    assert "secret" not in serialized


def test_collector_builds_topology_from_cached_inventory_and_filters_namespaces():
    apis, _ = _apis()
    collector = KubernetesInventoryCollector(
        settings=KubernetesCollectorConfig(
            cluster_id="test-cluster",
            environment_id="test",
            connection_mode="in_cluster",
        ),
        apis=apis,
    )

    collector.refresh()
    response = collector.get_topology(namespace="apps", limit=20)

    assert collector.ready
    assert response.cluster_name == "test-cluster"
    assert response.available_namespaces == ["apps"]
    assert response.summary.pods == 1
    assert response.summary.deployments == 1
    assert response.summary.services == 1
    assert response.summary.ingresses == 1
    assert any(node.id == "node:worker-1" for node in response.nodes)
    assert all(
        node.namespace in {None, "apps"}
        for node in response.nodes
    )


def test_collector_server_serves_cached_topology():
    response = build_kubernetes_topology(
        cluster_name="test-cluster",
        available_namespaces=["apps"],
        namespaces=[{"metadata": {"name": "apps"}}],
        nodes=[],
        pods=[],
        deployments=[],
        services=[],
        ingresses=[],
    )

    class StubCollector:
        ready = True

        def refresh(self):
            pass

        def get_topology(self, *, limit, namespace):
            assert limit == 25
            assert namespace == "apps"
            return response

        def close(self):
            pass

    with TestClient(create_app(StubCollector())) as client:
        result = client.get(
            "/api/v1/kubernetes/topology",
            params={"limit": 25, "namespace": "apps"},
        )

    assert result.status_code == 200
    assert result.json()["cluster_name"] == "test-cluster"


def test_api_topology_service_uses_collector_url(monkeypatch):
    expected = build_kubernetes_topology(
        cluster_name="test-cluster",
        available_namespaces=["apps"],
        namespaces=[{"metadata": {"name": "apps"}}],
        nodes=[],
        pods=[],
        deployments=[],
        services=[],
        ingresses=[],
    ).model_dump(mode="json")
    requested_urls = []

    class StubResponse:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def read(self):
            return json.dumps(expected).encode()

    def fake_urlopen(url, timeout):
        requested_urls.append((url, timeout))
        return StubResponse()

    monkeypatch.setenv(
        "OSHA_KUBERNETES_COLLECTOR_URL",
        "http://osha-kubernetes-collector:8090",
    )
    monkeypatch.setattr(
        "src.api.services.kubernetes_topology.urlopen",
        fake_urlopen,
    )

    service = KubernetesTopologyService()
    result = service.get_topology(limit=25, namespace="apps")

    assert result.cluster_name == "test-cluster"
    assert requested_urls == [
        (
            "http://osha-kubernetes-collector:8090/api/v1/kubernetes/topology?limit=25&namespace=apps",
            10.0,
        )
    ]
