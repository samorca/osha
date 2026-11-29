from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from threading import RLock
from typing import Any, Callable, Mapping, Optional, Sequence

from src.api.schema import KubernetesTopologyResponse
from src.api.services.kubernetes_topology import (
    MAX_TOPOLOGY_NODES,
    build_kubernetes_topology,
)
from src.collectors.kubernetes.client import (
    KubernetesAPIs,
    load_kubernetes_apis,
)
from src.collectors.kubernetes.config import KubernetesCollectorConfig


logger = logging.getLogger(__name__)
PAGE_SIZE = 500
REQUEST_TIMEOUT_SECONDS = 30


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _path(value: Mapping[str, Any], *keys: str) -> Any:
    current: Any = value
    for key in keys:
        current = _mapping(current).get(key)
    return current


def _project(
    resources: Sequence[Any],
    api_client: Any,
    *,
    kind: str,
) -> list[dict[str, Any]]:
    projected: list[dict[str, Any]] = []
    for resource in resources:
        serialized = _mapping(api_client.sanitize_for_serialization(resource))
        metadata = _mapping(serialized.get("metadata"))
        projected_metadata: dict[str, Any] = {}
        for key in ("name", "namespace"):
            if metadata.get(key) is not None:
                projected_metadata[key] = metadata[key]
        if kind == "pod":
            projected_metadata["labels"] = _mapping(metadata.get("labels"))

        item: dict[str, Any] = {"metadata": projected_metadata}
        if kind == "namespace":
            item["status"] = {"phase": _path(serialized, "status", "phase")}
        elif kind == "node":
            item["status"] = {
                "conditions": _path(serialized, "status", "conditions") or []
            }
        elif kind == "pod":
            item["spec"] = {
                "nodeName": _path(serialized, "spec", "nodeName"),
            }
            item["status"] = {
                "phase": _path(serialized, "status", "phase"),
                "containerStatuses": [
                    {"ready": _mapping(status).get("ready")}
                    for status in (_path(serialized, "status", "containerStatuses") or [])
                ],
            }
        elif kind == "deployment":
            item["spec"] = {
                "replicas": _path(serialized, "spec", "replicas"),
                "selector": {
                    "matchLabels": _path(
                        serialized,
                        "spec",
                        "selector",
                        "matchLabels",
                    )
                    or {}
                },
            }
            item["status"] = {
                "availableReplicas": _path(
                    serialized,
                    "status",
                    "availableReplicas",
                )
            }
        elif kind == "service":
            item["spec"] = {
                "type": _path(serialized, "spec", "type"),
                "selector": _path(serialized, "spec", "selector") or {},
            }
        elif kind == "ingress":
            item["spec"] = _project_ingress_spec(serialized)
        projected.append(item)
    return projected


def _project_ingress_spec(resource: Mapping[str, Any]) -> dict[str, Any]:
    spec = _mapping(resource.get("spec"))
    default_backend = _mapping(spec.get("defaultBackend"))
    default_service = _mapping(default_backend.get("service"))
    projected: dict[str, Any] = {}
    if default_service.get("name"):
        projected["defaultBackend"] = {
            "service": {"name": default_service["name"]},
        }

    rules: list[dict[str, Any]] = []
    for rule in spec.get("rules") or []:
        http = _mapping(_mapping(rule).get("http"))
        paths: list[dict[str, Any]] = []
        for path in http.get("paths") or []:
            backend = _mapping(_mapping(path).get("backend"))
            service = _mapping(backend.get("service"))
            if service.get("name"):
                paths.append(
                    {"backend": {"service": {"name": service["name"]}}}
                )
        if paths:
            rules.append({"http": {"paths": paths}})
    if rules:
        projected["rules"] = rules
    return projected


def _list_all(
    list_method: Callable[..., Any],
) -> list[Any]:
    items: list[Any] = []
    continuation: Optional[str] = None
    while True:
        page = list_method(
            limit=PAGE_SIZE,
            _continue=continuation,
            _request_timeout=REQUEST_TIMEOUT_SECONDS,
        )
        items.extend(page.items or [])
        continuation = getattr(page.metadata, "_continue", None)
        if not continuation:
            return items


@dataclass(frozen=True)
class KubernetesInventory:
    namespaces: tuple[dict[str, Any], ...]
    nodes: tuple[dict[str, Any], ...]
    pods: tuple[dict[str, Any], ...]
    deployments: tuple[dict[str, Any], ...]
    services: tuple[dict[str, Any], ...]
    ingresses: tuple[dict[str, Any], ...]


def collect_inventory(apis: KubernetesAPIs) -> KubernetesInventory:
    return KubernetesInventory(
        namespaces=tuple(
            _project(_list_all(apis.core.list_namespace), apis.api_client, kind="namespace")
        ),
        nodes=tuple(
            _project(_list_all(apis.core.list_node), apis.api_client, kind="node")
        ),
        pods=tuple(
            _project(
                _list_all(apis.core.list_pod_for_all_namespaces),
                apis.api_client,
                kind="pod",
            )
        ),
        deployments=tuple(
            _project(
                _list_all(apis.apps.list_deployment_for_all_namespaces),
                apis.api_client,
                kind="deployment",
            )
        ),
        services=tuple(
            _project(
                _list_all(apis.core.list_service_for_all_namespaces),
                apis.api_client,
                kind="service",
            )
        ),
        ingresses=tuple(
            _project(
                _list_all(apis.networking.list_ingress_for_all_namespaces),
                apis.api_client,
                kind="ingress",
            )
        ),
    )


class KubernetesInventoryCollector:
    def __init__(
        self,
        *,
        settings: Optional[KubernetesCollectorConfig] = None,
        apis: Optional[KubernetesAPIs] = None,
    ) -> None:
        self._settings = settings or KubernetesCollectorConfig.auto()
        self._apis = apis or load_kubernetes_apis(self._settings)
        self._lock = RLock()
        self._inventory: Optional[KubernetesInventory] = None
        self._last_error: Optional[str] = None

    @property
    def ready(self) -> bool:
        with self._lock:
            return self._inventory is not None and self._last_error is None

    def refresh(self) -> None:
        try:
            inventory = collect_inventory(self._apis)
        except Exception as exc:
            with self._lock:
                self._last_error = type(exc).__name__
            raise

        with self._lock:
            self._inventory = inventory
            self._last_error = None

    def get_topology(
        self,
        *,
        limit: int = MAX_TOPOLOGY_NODES,
        namespace: Optional[str] = None,
    ) -> KubernetesTopologyResponse:
        with self._lock:
            inventory = self._inventory
            last_error = self._last_error

        if inventory is None or last_error is not None:
            raise RuntimeError(
                "Kubernetes inventory has not completed a successful refresh"
            )

        available_namespaces = [
            str(_path(item, "metadata", "name"))
            for item in inventory.namespaces
            if _path(item, "metadata", "name")
        ]
        namespaces = inventory.namespaces
        if namespace is not None:
            namespaces = tuple(
                item
                for item in inventory.namespaces
                if _path(item, "metadata", "name") == namespace
            )

        def filter_namespace(items: Sequence[dict[str, Any]]) -> Sequence[dict[str, Any]]:
            if namespace is None:
                return items
            return tuple(
                item
                for item in items
                if _path(item, "metadata", "namespace") == namespace
            )

        return build_kubernetes_topology(
            cluster_name=self._settings.cluster_id or "kubernetes-default",
            available_namespaces=available_namespaces,
            namespaces=namespaces,
            nodes=inventory.nodes,
            pods=filter_namespace(inventory.pods),
            deployments=filter_namespace(inventory.deployments),
            services=filter_namespace(inventory.services),
            ingresses=filter_namespace(inventory.ingresses),
            limit=limit,
        )

    def close(self) -> None:
        self._apis.close()


__all__ = [
    "KubernetesInventory",
    "KubernetesInventoryCollector",
    "collect_inventory",
]
