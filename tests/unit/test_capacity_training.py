from datetime import datetime, timedelta, timezone

import numpy as np
import pytest

from src.forecasting.trained import (
    AutoregressiveCapacityPredictor,
    CAPACITY_FORECAST_MODEL_TYPE,
)
from src.forecasting.types import CapacityMetric, TelemetryPoint
from src.training import train_capacity_forecasting as training


@pytest.fixture
def outlier_series(monkeypatch):
    monkeypatch.setattr(training, "LOOKBACK_CANDIDATES", (3,))
    monkeypatch.setattr(training, "RIDGE_ALPHA_CANDIDATES", (1.0,))
    monkeypatch.setattr(training, "QUANTILE_ALPHA_CANDIDATES", (0.01,))
    rng = np.random.default_rng(19)
    values = np.where(rng.random(600) < 0.1, 90.0, 50.0)
    return {"source": [(index, float(value)) for index, value in enumerate(values)]}


def test_absolute_error_objective_handles_unpredictable_spikes(outlier_series):
    parameters, report = training._fit_metric("cpu", outlier_series)

    assert parameters["estimator"] == "quantile"
    assert report["test_mae"] < report["baseline_test_mae"]
    assert report["validation_mae"] < 6.0


def test_test_targets_never_change_selected_model(outlier_series):
    original, first_report = training._fit_metric("cpu", outlier_series)
    changed = {
        source: [(index, value if index < 480 else 0.0) for index, value in rows]
        for source, rows in outlier_series.items()
    }

    repeated, second_report = training._fit_metric("cpu", changed)

    assert repeated == original
    assert first_report["test_mae"] != second_report["test_mae"]


def test_selected_estimator_runs_in_existing_serving_format(outlier_series):
    parameters, _ = training._fit_metric("cpu", outlier_series)
    predictor = AutoregressiveCapacityPredictor({
        "schema_version": "1",
        "model_type": CAPACITY_FORECAST_MODEL_TYPE,
        "interval_seconds": 300,
        "metrics": {"cpu": parameters},
    })
    end = datetime(2026, 12, 3, tzinfo=timezone.utc)
    values = [50.0, 90.0, 50.0]
    history = [
        TelemetryPoint(end - timedelta(minutes=5 * (2 - index)), value)
        for index, value in enumerate(values)
    ]

    points, _, _ = predictor.predict(
        history, horizon_hours=1 / 12, step_minutes=5, metric=CapacityMetric.CPU,
    )
    expected = np.clip(
        np.dot(parameters["coefficients"], values[::-1]) + parameters["intercept"],
        0.0, 100.0,
    )

    assert predictor.trained_for(CapacityMetric.CPU, history)
    assert len(points) == 1
    assert points[0].value == pytest.approx(expected)
