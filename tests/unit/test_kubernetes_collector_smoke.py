from src.collectors.kub.client import (
    KubernetesConnectionInfo,
    KubernetesDiscoveryResult,
)
from src.collectors.kub.collector import (
    KubernetesCollectorConfig,
    collect_kubernetes,
)


class StubKubernetesClient:
    connection_info = KubernetesConnectionInfo(
        server="https://kubernetes.test",
        context="test-cluster",
    )

    def get_path(self, path: str) -> dict[str, str]:
        assert path == "/version"
        return {
            "major": "1",
            "minor": "30",
            "gitVersion": "v1.30.0",
        }

    def discover(self) -> KubernetesDiscoveryResult:
        return KubernetesDiscoveryResult()


def test_kubernetes_collector_builds_cluster_snapshot_with_injected_client() -> None:
    result = collect_kubernetes(
        config=KubernetesCollectorConfig(
            enabled_domains=frozenset({"cluster"}),
        ),
        client=StubKubernetesClient(),
    )

    assert result.complete
    assert result.cluster.name == "test-cluster"
    assert result.cluster.kubernetes_version == "1.30"
    assert result.domain_statuses["cluster"].succeeded
    assert not result.domain_statuses["pods"].enabled
