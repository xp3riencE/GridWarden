"""Tests for the calibrated IsolationForest + autoencoder anomaly detector."""

from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np
import pytest

from jyuneslymer.detection.anomaly import AnomalyDetector, QuantileCalibrator, model_input
from jyuneslymer.features import FEATURE_NAMES, build_matrix
from jyuneslymer.models import AttackType
from jyuneslymer.simulator import generate_dataset
from jyuneslymer.simulator.traffic import simulate_normal


def benign_matrix(seed: int, hours: float = 10.0, users: int = 30) -> np.ndarray:
    events, _ = simulate_normal(seed=seed, hours=hours, n_users=users)
    X, _ = build_matrix(events)
    return X


@pytest.fixture(scope="module")
def detector() -> AnomalyDetector:
    return AnomalyDetector(n_estimators=60, ae_max_iter=25, random_state=3).fit(
        benign_matrix(seed=21)
    )


def test_scores_are_in_unit_interval(detector: AnomalyDetector) -> None:
    scores = detector.score(benign_matrix(seed=22, hours=4.0))
    assert scores.min() >= 0.0 and scores.max() <= 1.0


def test_calibration_on_independent_benign_traffic(detector: AnomalyDetector) -> None:
    scores = detector.score(benign_matrix(seed=23))
    assert np.mean(scores >= 0.7) < 0.02
    assert np.median(scores) < 0.45


def test_attacks_score_higher_than_benign(detector: AnomalyDetector) -> None:
    events = generate_dataset(seed=24, hours=8.0, n_users=30, attacks_per_type=2)
    X, labels = build_matrix(events)
    y = np.array([lbl.value for lbl in labels])
    scores = detector.score(X)
    benign = scores[y == AttackType.NORMAL.value]
    for attack in (AttackType.BRUTE_FORCE, AttackType.ENUMERATION, AttackType.RANSOMWARE,
                   AttackType.MASS_DELETION):
        assert np.median(scores[y == attack.value]) > np.quantile(benign, 0.95), attack


def test_single_row_fast_path_matches_batch(detector: AnomalyDetector) -> None:
    X = benign_matrix(seed=25, hours=2.0)[:40]
    batch, batch_if, batch_ae = detector.score_components(X)
    for i in range(X.shape[0]):
        one, one_if, one_ae = detector.score_components(X[i])
        assert one[0] == pytest.approx(batch[i], abs=1e-9)
        assert one_if[0] == pytest.approx(batch_if[i], abs=1e-9)
        assert one_ae[0] == pytest.approx(batch_ae[i], abs=1e-9)


def test_compiled_forest_equals_sklearn(detector: AnomalyDetector) -> None:
    X = benign_matrix(seed=26, hours=2.0)[:25]
    S = detector._standardize(model_input(X))
    expected = -detector.forest_.score_samples(S)
    got = np.array([detector._compiled.score(row) for row in S])
    np.testing.assert_allclose(got, expected, rtol=0, atol=1e-12)


def test_autoencoder_forward_equals_predict(detector: AnomalyDetector) -> None:
    S = detector._standardize(model_input(benign_matrix(seed=27, hours=2.0)[:50]))
    np.testing.assert_allclose(detector._ae_forward(S), detector.autoencoder_.predict(S),
                               atol=1e-10)


def test_save_load_roundtrip(detector: AnomalyDetector, tmp_path: Path) -> None:
    X = benign_matrix(seed=28, hours=2.0)[:30]
    path = tmp_path / "anomaly.joblib"
    detector.save(path)
    loaded = AnomalyDetector.load(path)
    np.testing.assert_allclose(loaded.score(X), detector.score(X))
    np.testing.assert_allclose(loaded.score(X[0]), detector.score(X[0]))


def test_load_rejects_foreign_objects(tmp_path: Path) -> None:
    path = tmp_path / "not-a-model.joblib"
    joblib.dump({"hello": "world"}, path)
    with pytest.raises(TypeError):
        AnomalyDetector.load(path)


def test_input_validation() -> None:
    with pytest.raises(ValueError):
        AnomalyDetector().fit(np.zeros((50, len(FEATURE_NAMES))))
    with pytest.raises(ValueError):
        model_input(np.zeros((3, 5)))
    bad = np.zeros((2, len(FEATURE_NAMES)))
    bad[0, 0] = np.nan
    with pytest.raises(ValueError):
        model_input(bad)
    with pytest.raises(RuntimeError):
        AnomalyDetector().score(np.zeros((1, len(FEATURE_NAMES))))


# ----------------------------------------------------------------------------- calibrator
def test_quantile_calibrator_mapping() -> None:
    rng = np.random.default_rng(0)
    raw = rng.normal(0.0, 1.0, 20_000)
    cal = QuantileCalibrator().fit(raw)
    knee = np.quantile(raw, 0.995)
    assert cal.transform(np.array([raw.min() - 1]))[0] == pytest.approx(0.0)
    assert cal.transform(np.array([knee]))[0] == pytest.approx(0.6, abs=0.01)
    assert cal.transform(np.array([knee + 50]))[0] == pytest.approx(1.0, abs=1e-6)
    grid = np.linspace(-5, 15, 500)
    mapped = cal.transform(grid)
    assert np.all(np.diff(mapped) >= -1e-12)  # monotone
    assert np.mean(cal.transform(raw) >= 0.7) < 0.005


def test_quantile_calibrator_needs_data() -> None:
    with pytest.raises(ValueError):
        QuantileCalibrator().fit(np.zeros(3))
    with pytest.raises(RuntimeError):
        QuantileCalibrator().transform(np.zeros(3))
