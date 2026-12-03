import pytest

from src.ai.config import from_environment
from src.ai.loader import AIModelDiscoveryResult, AIModelLoader
from src.ai.schema import AIModelDescriptor, AIModelFamily, AIModelIdentity


def test_all_model_families_are_enabled_by_default() -> None:
    config = from_environment(environ={})

    assert config.enabled
    assert set(config.allowed_families) == {
        family.value
        for family in AIModelFamily
        if family is not AIModelFamily.CUSTOM
    }


def test_family_environment_flag_disables_only_that_family() -> None:
    config = from_environment(
        environ={"OSHA_EVENT_MODEL_ENABLED": "false"}
    )

    assert AIModelFamily.EVENT.value not in config.allowed_families
    assert len(config.allowed_families) == 5
    assert config.enabled


def test_disabling_all_model_families_disables_model_serving() -> None:
    config = from_environment(
        environ={
            "OSHA_MODEL_FAMILIES_ENABLED": "false",
        }
    )

    assert not config.enabled
    assert config.allowed_families == ()


def test_disabling_every_family_keeps_ai_config_valid_but_unavailable() -> None:
    environment = {
        "OSHA_EVENT_MODEL_ENABLED": "false",
        "OSHA_ANOMALY_MODEL_ENABLED": "false",
        "OSHA_INCIDENT_ROOT_CAUSE_MODEL_ENABLED": "false",
        "OSHA_DECISION_RISK_MODEL_ENABLED": "false",
        "OSHA_REMEDIATION_RANKING_MODEL_ENABLED": "false",
        "OSHA_CAPACITY_FORECASTING_MODEL_ENABLED": "false",
    }

    config = from_environment(environ=environment)
    config.validate()

    assert not config.enabled
    assert config.allowed_families == ()


@pytest.mark.parametrize("operation", ["discover_and_register", "refresh"])
def test_discovery_skips_disabled_families_without_hiding_them(
    monkeypatch, operation: str
) -> None:
    config = from_environment(environ={"OSHA_EVENT_MODEL_ENABLED": "false"})
    loader = AIModelLoader(config=config)
    descriptors = [
        AIModelDescriptor(
            identity=AIModelIdentity(model_name=family, family=family, version="1"),
            path=f"/models/{family}",
        )
        for family in (AIModelFamily.EVENT.value, AIModelFamily.ANOMALY.value)
    ]
    discovered = AIModelDiscoveryResult(descriptors=descriptors)
    monkeypatch.setattr(loader, "discover", lambda **kwargs: discovered)

    outcome = getattr(loader, operation)()
    result = outcome[0] if operation == "discover_and_register" else outcome

    assert result.descriptors == tuple(descriptors)
    assert [item.identity.family for item in loader.registry.descriptors()] == [
        AIModelFamily.ANOMALY.value
    ]
    if operation == "refresh":
        loader.refresh()
        assert len(loader.registry.descriptors()) == 1
