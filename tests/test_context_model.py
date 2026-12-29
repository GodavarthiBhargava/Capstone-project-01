"""Tests for the context-aware risk model (v2)."""

import joblib
import numpy as np
import pytest

from ai_risk_engine import train_context_model as ctx
from ai_risk_engine.feature_engineering import get_feature_names

CRITICALITY = get_feature_names().index("asset_criticality")

# [severity, confidence, asset_criticality, network_exposure, threat_intelligence]
SAMPLES = np.array([
    [2.5, 0.70, 5.0, 0.15, 0.20],
    [5.5, 0.85, 5.0, 0.30, 0.40],
    [7.5, 0.90, 5.0, 0.36, 0.55],
    [9.8, 0.95, 5.0, 0.90, 0.80],
])


@pytest.fixture(scope="module")
def model():
    return joblib.load(ctx.NEW_MODEL)


def test_v2_model_loads(model):
    assert model.n_features_in_ == len(get_feature_names())
    scores = model.predict(SAMPLES)
    assert ((scores >= 0) & (scores <= 10)).all()


def test_v2_score_rises_with_asset_criticality(model):
    low, high = SAMPLES.copy(), SAMPLES.copy()
    low[:, CRITICALITY] = 2.0
    high[:, CRITICALITY] = 9.0
    assert (model.predict(high) > model.predict(low)).all()


def test_training_is_reproducible_with_same_seed():
    findings = {a: ctx.load_findings(a) for a in ctx.APPS}
    first, second = (
        ctx.train(ctx.build_training_data(findings), ctx.APPS).predict(SAMPLES)
        for _ in range(2)
    )
    np.testing.assert_array_equal(first, second)
