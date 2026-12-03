import asyncio

from src.ai.config import (
    AIConfig,
)
from src.ai.registry import (
    AIModelRegistry,
)
from src.api.config import (
    APIConfig,
)
from src.api.dependencies import (
    create_api_dependencies,
)
from src.api.services.inference import (
    InferenceService,
)
from src.api.persistence import (
    SQLAlchemyAutomationRuleRepository,
    SQLAlchemyDecisionRepository,
    SQLAlchemyIncidentRepository,
    SQLAlchemyRemediationRepository,
)


def test_create_api_dependencies_registers_route_services() -> None:
    dependencies = create_api_dependencies(
        config=APIConfig(),
    )

    assert set(dependencies.services) == {
        "accelerators",
        "automation",
        "capacity_forecasting",
        "decisions",
        "frameworks",
        "incidents",
        "inference",
        "kubernetes_topology",
        "models",
        "observability",
        "remediation",
        "telemetry",
    }

    assert isinstance(
        dependencies.services["incidents"].repository,
        SQLAlchemyIncidentRepository,
    )
    assert isinstance(
        dependencies.services["decisions"].repository,
        SQLAlchemyDecisionRepository,
    )
    assert isinstance(
        dependencies.services["remediation"].repository,
        SQLAlchemyRemediationRepository,
    )
    assert isinstance(
        dependencies.services["automation"].repository,
        SQLAlchemyAutomationRuleRepository,
    )
    assert dependencies.config.features.decision_evaluation_enabled
    assert dependencies.config.features.remediation_plan_creation_enabled
    assert dependencies.config.features.remediation_approval_enabled
    assert dependencies.config.features.remediation_execution_enabled
    assert not dependencies.config.features.remediation_live_execution_enabled


def test_create_api_dependencies_preserves_shared_empty_model_registry() -> None:
    ai_config = AIConfig()
    registry = AIModelRegistry(config=ai_config)

    dependencies = create_api_dependencies(
        config=APIConfig(),
        ai_config=ai_config,
        model_registry=registry,
    )
    pipeline = dependencies.ai_pipeline

    assert dependencies.model_registry is registry
    assert dependencies.model_loader.registry is registry
    assert pipeline.registry is registry
    assert pipeline.loader is dependencies.model_loader
    assert pipeline.router.registry is registry
    assert pipeline.inference.registry is registry
    assert pipeline.health.registry is registry
    assert pipeline.health.loader is dependencies.model_loader


def test_api_lifecycle_initializes_and_closes_database(monkeypatch) -> None:
    class Database:
        ready = False

        def start(self):
            self.ready = True

        def ensure_orm_schema(self):
            self.schema_ready = True

        def stop(self):
            self.ready = False

        @staticmethod
        def telemetry_repository():
            class Repository:
                @staticmethod
                def ensure_schema():
                    pass

            return Repository()

    class AIPipelineStub:
        @staticmethod
        async def start():
            return None

    database = Database()
    dependencies = create_api_dependencies(
        config=APIConfig(),
        ai_pipeline=AIPipelineStub(),
        database_pipeline=database,
    )
    framework_service = dependencies.services["frameworks"]
    observability_started = []
    monkeypatch.setattr(
        dependencies.services["observability"],
        "start",
        lambda: observability_started.append(True),
    )

    asyncio.run(dependencies.start())
    assert database.ready
    assert database.schema_ready
    assert dependencies.ready
    assert framework_service.ready
    assert observability_started == [True]

    asyncio.run(dependencies.close())
    assert not database.ready
    assert not framework_service.ready


def test_inference_service_uses_pipeline_health_check() -> None:
    class Pipeline:
        health = object()

        @staticmethod
        def health_check(*, deep: bool = False) -> dict[str, object]:
            return {
                "status": "healthy",
                "ready": True,
                "deep": deep,
            }

    service = InferenceService(
        config=APIConfig(),
        pipeline=Pipeline(),
    )

    assert service.health() == {
        "status": "healthy",
        "ready": True,
        "deep": False,
    }
