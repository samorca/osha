from __future__ import annotations

import logging
import os
import json
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import urlopen

from threading import RLock
from typing import (
    Any,
    Dict,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Tuple,
)

from src.api.errors import FeatureDisabledError, ServiceUnavailableAPIError
from src.core.validation import boolean
from src.api.schema import (
    KubernetesTopologyEdgeResponse,
    KubernetesTopologyNodeResponse,
    KubernetesTopologyResponse,
    KubernetesTopologySummaryResponse,
)
from src.integrations.errors import IntegrationError
from src.integrations.kubernetes.client import KubernetesClient
from src.integrations.kubernetes.config import from_environment


logger = logging.getLogger(__name__)

KUBERNETES_TOPOLOGY_SERVICE_NAME = "kubernetes_topology"
MAX_TOPOLOGY_NODES = 1000
MAX_TOPOLOGY_EDGES = 5000


def _object(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _metadata(resource: Any) -> Mapping[str, Any]:
    return _object(_object(resource).get("metadata"))


def _name(resource: Any) -> Optional[str]:
    value = _metadata(resource).get("name")
    return str(value) if value else None


def _namespace(resource: Any) -> Optional[str]:
    value = _metadata(resource).get("namespace")
    return str(value) if value else None


def _status(resource: Any) -> Mapping[str, Any]:
    return _object(_object(resource).get("status"))


def _conditions(resource: Any) -> Sequence[Mapping[str, Any]]:
    conditions = _status(resource).get("conditions") or []
    return tuple(_object(condition) for condition in conditions)


def _ready_status(resource: Any) -> str:
    ready = next(
        (
            condition.get("status")
            for condition in _conditions(resource)
            if condition.get("type") == "Ready"
        ),
        None,
    )
    if ready == "True":
        return "healthy"
    if ready == "False":
        return "offline"
    return "unknown"


def _pod_status(resource: Any) -> str:
    status = _status(resource)
    phase = str(status.get("phase") or "").lower()
    if phase == "failed":
        return "critical"
    if phase == "succeeded":
        return "offline"
    if phase != "running":
        return "warning" if phase == "pending" else "unknown"

    containers = status.get("containerStatuses") or []
    if containers and all(_object(item).get("ready") is True for item in containers):
        return "healthy"
    return "warning"


def _deployment_status(resource: Any) -> str:
    spec = _object(_object(resource).get("spec"))
    status = _status(resource)
    desired = int(spec.get("replicas") or 0)
    available = int(status.get("availableReplicas") or 0)
    return "healthy" if available >= desired else "warning"


def _matches(selector: Any, labels: Any) -> bool:
    selector_values = _object(selector)
    label_values = _object(labels)
    return bool(selector_values) and all(
        label_values.get(key) == value
        for key, value in selector_values.items()
    )


def _node(
    identifier: str,
    label: str,
    resource_type: str,
    status: str = "unknown",
    namespace: Optional[str] = None,
    subtitle: Optional[str] = None,
    metadata: Optional[str] = None,
) -> KubernetesTopologyNodeResponse:
    return KubernetesTopologyNodeResponse(
        id=identifier,
        label=label,
        resource_type=resource_type,
        status=status,
        namespace=namespace,
        subtitle=subtitle,
        metadata=metadata,
    )


def _add_namespaced_resource(
    resource: Any,
    *,
    resource_type: str,
    status: str,
    subtitle: str,
    graph_nodes: List[KubernetesTopologyNodeResponse],
    known_namespaces: set[str],
    graph_edges: List[KubernetesTopologyEdgeResponse],
) -> Optional[str]:
    name = _name(resource)
    namespace = _namespace(resource)
    if not name or not namespace:
        return None

    identifier = f"{resource_type}:{namespace}/{name}"
    graph_nodes.append(
        _node(
            identifier,
            name,
            resource_type,
            status,
            namespace,
            subtitle,
        )
    )
    namespace_id = f"namespace:{namespace}"
    if namespace in known_namespaces:
        graph_edges.append(
            KubernetesTopologyEdgeResponse(
                id=f"{namespace_id}->{identifier}:contains",
                source=namespace_id,
                target=identifier,
                label="contains",
                relationship="contains",
            )
        )
    return identifier


def build_kubernetes_topology(
    *,
    cluster_name: str,
    available_namespaces: Iterable[str],
    namespaces: Iterable[Any],
    nodes: Iterable[Any],
    pods: Iterable[Any],
    deployments: Iterable[Any],
    services: Iterable[Any],
    ingresses: Iterable[Any],
    limit: int = MAX_TOPOLOGY_NODES,
) -> KubernetesTopologyResponse:
    namespace_items = tuple(namespaces)
    node_items = tuple(nodes)
    pod_items = tuple(pods)
    deployment_items = tuple(deployments)
    service_items = tuple(services)
    ingress_items = tuple(ingresses)

    graph_nodes = [
        _node("cluster", cluster_name, "cluster", subtitle="Kubernetes control plane"),
    ]
    graph_edges: List[KubernetesTopologyEdgeResponse] = []
    known_namespaces = set()

    def add_edge(source: str, target: str, label: str) -> None:
        graph_edges.append(
            KubernetesTopologyEdgeResponse(
                id=f"{source}->{target}:{label}",
                source=source,
                target=target,
                label=label,
                relationship=label,
            )
        )

    for resource in namespace_items:
        name = _name(resource)
        if not name:
            continue
        identifier = f"namespace:{name}"
        known_namespaces.add(name)
        phase = str(_status(resource).get("phase") or "").lower()
        namespace_status = {
            "active": "healthy",
            "terminating": "warning",
        }.get(phase, "unknown")
        graph_nodes.append(
            _node(
                identifier,
                name,
                "namespace",
                namespace_status,
                subtitle="Namespace",
            )
        )
        add_edge("cluster", identifier, "contains")

    for resource in node_items:
        name = _name(resource)
        if not name:
            continue
        identifier = f"node:{name}"
        graph_nodes.append(
            _node(identifier, name, "node", _ready_status(resource), subtitle="Node")
        )
        add_edge("cluster", identifier, "contains")

    deployment_ids: Dict[Tuple[str, str], str] = {}
    for resource in deployment_items:
        namespace = _namespace(resource)
        name = _name(resource)
        if not namespace or not name:
            continue
        status = _status(resource)
        desired = int(_object(_object(resource).get("spec")).get("replicas") or 0)
        available = int(status.get("availableReplicas") or 0)
        identifier = _add_namespaced_resource(
            resource,
            resource_type="deployment",
            status=_deployment_status(resource),
            subtitle=f"{available}/{desired} replicas available",
            graph_nodes=graph_nodes,
            known_namespaces=known_namespaces,
            graph_edges=graph_edges,
        )
        if identifier:
            deployment_ids[(namespace, name)] = identifier

    service_ids: Dict[Tuple[str, str], str] = {}
    for resource in service_items:
        namespace = _namespace(resource)
        name = _name(resource)
        if not namespace or not name:
            continue
        spec = _object(_object(resource).get("spec"))
        identifier = _add_namespaced_resource(
            resource,
            resource_type="service",
            status="unknown",
            subtitle=str(spec.get("type") or "Service"),
            graph_nodes=graph_nodes,
            known_namespaces=known_namespaces,
            graph_edges=graph_edges,
        )
        if identifier:
            service_ids[(namespace, name)] = identifier

    ingress_ids: Dict[Tuple[str, str], str] = {}
    for resource in ingress_items:
        namespace = _namespace(resource)
        name = _name(resource)
        if not namespace or not name:
            continue
        identifier = _add_namespaced_resource(
            resource,
            resource_type="ingress",
            status="unknown",
            subtitle="Ingress",
            graph_nodes=graph_nodes,
            known_namespaces=known_namespaces,
            graph_edges=graph_edges,
        )
        if identifier:
            ingress_ids[(namespace, name)] = identifier

    pod_ids: Dict[Tuple[str, str], str] = {}
    for resource in pod_items:
        namespace = _namespace(resource)
        name = _name(resource)
        if not namespace or not name:
            continue
        pod_spec = _object(_object(resource).get("spec"))
        node_name = pod_spec.get("nodeName")
        identifier = _add_namespaced_resource(
            resource,
            resource_type="pod",
            status=_pod_status(resource),
            subtitle=str(pod_spec.get("nodeName") or "Unscheduled"),
            graph_nodes=graph_nodes,
            known_namespaces=known_namespaces,
            graph_edges=graph_edges,
        )
        if not identifier:
            continue
        pod_ids[(namespace, name)] = identifier
        if node_name:
            add_edge(identifier, f"node:{node_name}", "runs on")

    for resource in deployment_items:
        namespace = _namespace(resource)
        name = _name(resource)
        if not namespace or not name:
            continue
        selector = _object(_object(_object(resource).get("spec")).get("selector")).get(
            "matchLabels"
        )
        deployment_id = deployment_ids.get((namespace, name))
        if not deployment_id:
            continue
        for pod in pod_items:
            if _namespace(pod) != namespace:
                continue
            labels = _metadata(pod).get("labels")
            if _matches(selector, labels):
                pod_name = _name(pod)
                pod_id = pod_ids.get((namespace, pod_name or ""))
                if pod_id:
                    add_edge(deployment_id, pod_id, "selects")

    for resource in service_items:
        namespace = _namespace(resource)
        name = _name(resource)
        if not namespace or not name:
            continue
        selector = _object(_object(resource).get("spec")).get("selector")
        service_id = service_ids.get((namespace, name))
        if not service_id or not isinstance(selector, Mapping):
            continue
        for pod in pod_items:
            if _namespace(pod) != namespace:
                continue
            if _matches(selector, _metadata(pod).get("labels")):
                pod_name = _name(pod)
                pod_id = pod_ids.get((namespace, pod_name or ""))
                if pod_id:
                    add_edge(service_id, pod_id, "selects")

    for resource in ingress_items:
        namespace = _namespace(resource)
        name = _name(resource)
        if not namespace or not name:
            continue
        ingress_id = ingress_ids.get((namespace, name))
        if not ingress_id:
            continue
        spec = _object(_object(resource).get("spec"))
        backends = []
        default_backend = _object(spec.get("defaultBackend"))
        default_service = _object(default_backend.get("service"))
        if default_service.get("name"):
            backends.append(default_service["name"])
        for rule in spec.get("rules") or []:
            http = _object(_object(rule).get("http"))
            for path in http.get("paths") or []:
                backend = _object(_object(path).get("backend"))
                service = _object(backend.get("service"))
                if service.get("name"):
                    backends.append(service["name"])
        for service_name in set(backends):
            service_id = service_ids.get((namespace, str(service_name)))
            if service_id:
                add_edge(ingress_id, service_id, "references")

    counts = KubernetesTopologySummaryResponse(
        namespaces=len(namespace_items),
        nodes=len(node_items),
        pods=len(pod_items),
        deployments=len(deployment_items),
        services=len(service_items),
        ingresses=len(ingress_items),
    )
    truncated = len(graph_nodes) > limit or len(graph_edges) > MAX_TOPOLOGY_EDGES
    visible_nodes = graph_nodes[:limit]
    visible_ids = {item.id for item in visible_nodes}
    visible_edges = [
        edge
        for edge in graph_edges
        if edge.source in visible_ids and edge.target in visible_ids
    ][:MAX_TOPOLOGY_EDGES]
    total_visible_edges = sum(
        1
        for edge in graph_edges
        if edge.source in visible_ids and edge.target in visible_ids
    )
    truncated = truncated or len(visible_edges) < total_visible_edges

    return KubernetesTopologyResponse(
        cluster_name=cluster_name,
        available_namespaces=sorted(set(available_namespaces)),
        nodes=visible_nodes,
        edges=visible_edges,
        summary=counts,
        truncated=truncated,
    )


class KubernetesTopologyService:
    def __init__(self) -> None:
        self._enabled = boolean(
            os.getenv("OSHA_KUBERNETES_DISCOVERY_ENABLED", "true"),
            name="OSHA_KUBERNETES_DISCOVERY_ENABLED",
        )
        self._config = from_environment()
        self._collector_url = os.getenv(
            "OSHA_KUBERNETES_COLLECTOR_URL",
            "",
        ).strip().rstrip("/")
        self._collector_timeout = float(
            os.getenv("OSHA_KUBERNETES_COLLECTOR_TIMEOUT_SECONDS", "10")
        )
        self._client = (
            None
            if self._collector_url
            else KubernetesClient(config=self._config)
        )
        self._lock = RLock()

    def get_topology(
        self,
        *,
        limit: int = MAX_TOPOLOGY_NODES,
        namespace: Optional[str] = None,
    ) -> KubernetesTopologyResponse:
        if not self._enabled:
            raise FeatureDisabledError(
                details={"resource": "kubernetes_inventory"},
            )

        if not 1 <= limit <= MAX_TOPOLOGY_NODES:
            raise ValueError(f"limit must be between 1 and {MAX_TOPOLOGY_NODES}")

        with self._lock:
            if self._collector_url:
                return self._get_collector_topology(
                    limit=limit,
                    namespace=namespace,
                )
            try:
                if self._client is None:
                    raise RuntimeError("Kubernetes client is not configured")
                if not self._client.connected:
                    self._client.connect()
                all_namespaces = self._client.list_namespaces()
                namespace_names = [
                    name
                    for item in all_namespaces
                    if (name := _name(item)) is not None
                ]
                selected_namespaces = (
                    [
                        item
                        for item in all_namespaces
                        if _name(item) == namespace
                    ]
                    if namespace
                    else all_namespaces
                )
                return build_kubernetes_topology(
                    cluster_name=self._config.target_id,
                    available_namespaces=namespace_names,
                    namespaces=selected_namespaces,
                    nodes=self._client.list_nodes(),
                    pods=self._client.list_pods(namespace=namespace),
                    deployments=self._client.list_deployments(namespace=namespace),
                    services=self._client.list_services(namespace=namespace),
                    ingresses=self._client.list_ingresses(namespace=namespace),
                    limit=limit,
                )
            except IntegrationError as exc:
                logger.warning(
                    "Kubernetes topology discovery failed",
                    extra={
                        "kubernetes_topology": {
                            "error_type": type(exc).__name__,
                            "error_code": getattr(exc, "code", None),
                        }
                    },
                )
                raise ServiceUnavailableAPIError(
                    "Kubernetes inventory is unavailable. Check cluster connectivity and read-only RBAC."
                ) from exc

    def _get_collector_topology(
        self,
        *,
        limit: int,
        namespace: Optional[str],
    ) -> KubernetesTopologyResponse:
        query = urlencode(
            {
                key: value
                for key, value in {
                    "limit": limit,
                    "namespace": namespace,
                }.items()
                if value is not None
            }
        )
        url = f"{self._collector_url}/api/v1/kubernetes/topology?{query}"
        try:
            with urlopen(url, timeout=self._collector_timeout) as response:
                payload = json.loads(response.read())
            return KubernetesTopologyResponse.model_validate(payload)
        except HTTPError as exc:
            logger.warning(
                "Kubernetes collector returned an error",
                extra={
                    "kubernetes_topology": {
                        "status_code": exc.code,
                    }
                },
            )
            raise ServiceUnavailableAPIError(
                "Kubernetes inventory collector is unavailable."
            ) from exc
        except (URLError, TimeoutError, json.JSONDecodeError, ValueError) as exc:
            logger.warning(
                "Kubernetes collector request failed",
                extra={
                    "kubernetes_topology": {
                        "error_type": type(exc).__name__,
                    }
                },
            )
            raise ServiceUnavailableAPIError(
                "Kubernetes inventory collector is unavailable."
            ) from exc

    def close(self) -> None:
        with self._lock:
            if self._client is not None and self._client.connected:
                self._client.close()


def register_kubernetes_topology_service(dependencies: Any) -> None:
    dependencies.register_service(
        KUBERNETES_TOPOLOGY_SERVICE_NAME,
        KubernetesTopologyService(),
    )


__all__ = [
    "KUBERNETES_TOPOLOGY_SERVICE_NAME",
    "MAX_TOPOLOGY_NODES",
    "build_kubernetes_topology",
    "KubernetesTopologyService",
    "register_kubernetes_topology_service",
]
