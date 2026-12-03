from src.collectors.lin import pressure
from src.collectors.lin.pressure import (
    LinuxPressureLevel,
    LinuxPressureSample,
    LinuxResourcePressure,
    collect_pressure_domain,
)
from src.collectors.lin.schema import LinuxResourceKind
from src.collectors.lin.system import LinuxSystemIdentity


def test_pressure_collection_emits_canonical_pressure_resource(monkeypatch) -> None:
    identity = LinuxSystemIdentity(
        host_id="host-test",
        hostname="host-test",
    )
    sample = LinuxResourcePressure(
        resource="cpu",
        some=LinuxPressureSample(
            category="some",
            average_10=1.0,
        ),
        level=LinuxPressureLevel.LOW,
        evaluated_value=1.0,
        evaluated_category="some",
    )
    monkeypatch.setattr(
        pressure,
        "collect_host_pressure",
        lambda **_: ((sample,), ()),
    )

    result = collect_pressure_domain(
        identity=identity,
        include_cgroup_pressure=False,
    )

    assert len(result.resources) == 1
    assert result.resources[0].kind is LinuxResourceKind.PRESSURE
