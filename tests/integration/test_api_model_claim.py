import shutil
import subprocess
from pathlib import Path

import pytest
import yaml


CHART = Path(__file__).resolve().parents[2] / "infra/helm/osha"
pytestmark = pytest.mark.skipif(shutil.which("helm") is None, reason="helm is required")


def render(*settings):
    command = ["helm", "template", "osha", str(CHART), "--namespace", "osha"]
    for setting in settings:
        command.extend(["--set", setting])
    output = subprocess.run(command, check=True, capture_output=True, text=True)
    return {
        (document["kind"], document["metadata"]["name"]): document
        for document in yaml.safe_load_all(output.stdout)
        if document
    }


@pytest.mark.parametrize("persistent", ["false", "true"])
def test_existing_api_model_claim_preserves_other_workloads(persistent):
    baseline = render(f"persistence.enabled={persistent}")
    changed = render(
        f"persistence.enabled={persistent}",
        "api.modelExistingClaim=reviewed-model-release",
    )
    api_key = ("Deployment", "osha-api")
    assert {
        key: value for key, value in changed.items() if key != api_key
    } == {
        key: value for key, value in baseline.items() if key != api_key
    }

    original = baseline[api_key]["spec"]["template"]["spec"]
    pod = changed[api_key]["spec"]["template"]["spec"]
    assert original["initContainers"][0]["name"] == "seed-models"
    assert "initContainers" not in pod
    assert pod["containers"][0]["lifecycle"]["preStop"] == (
        original["containers"][0]["lifecycle"]["preStop"]
    )
    mounts = pod["containers"][0]["volumeMounts"]
    assert {
        "name": "api-models",
        "mountPath": "/app/models",
        "readOnly": True,
    } in mounts
    volumes = {volume["name"]: volume for volume in pod["volumes"]}
    assert volumes["api-models"]["persistentVolumeClaim"] == {
        "claimName": "reviewed-model-release"
    }
    assert ("osha-data" in volumes) == (persistent == "true")
    assert "models" not in volumes
    assert changed[api_key]["spec"]["strategy"] == baseline[api_key]["spec"]["strategy"]
