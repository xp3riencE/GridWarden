"""Tests for the supervised attack classifier."""

from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np
import pytest

from jyuneslymer.detection.classifier import AttackClassifier
from jyuneslymer.features import FEATURE_INDEX, FEATURE_NAMES, build_matrix
from jyuneslymer.models import AttackType
from jyuneslymer.simulator import generate_dataset


@pytest.fixture(scope="module")
def data() -> tuple[np.ndarray, list[AttackType]]:
    events = generate_dataset(seed=31, hours=8.0, n_users=24, attacks_per_type=3)
    return build_matrix(events)


@pytest.fixture(scope="module")
def clf(data: tuple[np.ndarray, list[AttackType]]) -> AttackClassifier:
    X, y = data
    return AttackClassifier(max_iter=60, random_state=1).fit(X, y)


def test_predict_returns_class_confidence_and_probabilities(
    clf: AttackClassifier, data: tuple[np.ndarray, list[AttackType]]
) -> None:
    X, _ = data
    attack, confidence, probs = clf.predict(X[0])
    assert isinstance(attack, AttackType)
    assert set(probs) == {a.value for a in AttackType}
    assert sum(probs.values()) == pytest.approx(1.0)
    assert confidence == pytest.approx(probs[attack.value])
    assert confidence == pytest.approx(max(probs.values()))


def test_classifier_learns_the_training_data(
    clf: AttackClassifier, data: tuple[np.ndarray, list[AttackType]]
) -> None:
    X, y = data
    proba = clf.predict_proba(X)
    predicted = np.array([clf.classes_[i].value for i in proba.argmax(axis=1)])
    truth = np.array([lbl.value for lbl in y])
    assert np.mean(predicted == truth) > 0.95
    for attack in (AttackType.BRUTE_FORCE, AttackType.MASS_DELETION, AttackType.RANSOMWARE):
        mask = truth == attack.value
        assert np.mean(predicted[mask] == attack.value) > 0.8, attack


def test_independent_data_generalisation(clf: AttackClassifier) -> None:
    # Two independent seeds: one 6 h day with 2 sessions per attack type is too small a
    # sample for a stable event-level recall (a single long session can swing it by 5%).
    blocks = [build_matrix(generate_dataset(seed=s, hours=6.0, n_users=24, attacks_per_type=2))
              for s in (32, 33)]
    X = np.vstack([b[0] for b in blocks])
    truth = np.array([lbl.value for b in blocks for lbl in b[1]])
    p_attack = clf.p_attack(clf.predict_proba(X))
    benign = truth == AttackType.NORMAL.value
    # A traveller's location stays new until it earned trust (hours), so in a 6 h day all
    # of one traveller's requests carry new_country=1: the classifier alone cannot tell
    # them from credential misuse (the engine's fusion handles that). Judge the rest.
    abroad = X[:, FEATURE_INDEX["new_country"]] >= 1.0
    assert np.mean(p_attack[benign & ~abroad] >= 0.5) < 0.03
    assert np.mean(p_attack[benign] >= 0.5) < 0.08
    assert np.mean(p_attack[~benign] >= 0.5) > 0.7


def test_single_row_fast_path_matches_sklearn(
    clf: AttackClassifier, data: tuple[np.ndarray, list[AttackType]]
) -> None:
    X, _ = data
    assert clf._compiled is not None
    rows = X[:: max(1, X.shape[0] // 60)]
    expected = clf.predict_proba(rows)  # batch path: sklearn
    for row, exp in zip(rows, expected, strict=True):
        np.testing.assert_allclose(clf.predict_proba(row.reshape(1, -1))[0], exp, atol=1e-9)


def test_save_load_roundtrip(
    clf: AttackClassifier, data: tuple[np.ndarray, list[AttackType]], tmp_path: Path
) -> None:
    X, _ = data
    path = tmp_path / "classifier.joblib"
    clf.save(path)
    loaded = AttackClassifier.load(path)
    assert loaded.classes_ == clf.classes_
    assert loaded._compiled is not None  # rebuilt and re-verified after unpickling
    np.testing.assert_allclose(loaded.predict_proba(X[:100]), clf.predict_proba(X[:100]))
    assert loaded.predict(X[5])[0] == clf.predict(X[5])[0]


def test_load_rejects_foreign_objects(tmp_path: Path) -> None:
    path = tmp_path / "x.joblib"
    joblib.dump([1, 2, 3], path)
    with pytest.raises(TypeError):
        AttackClassifier.load(path)


def test_hard_negatives_are_up_weighted() -> None:
    clf = AttackClassifier(hard_negative_weight=8.0, new_ip_negative_weight=2.0)
    X = np.zeros((4, len(FEATURE_NAMES)))
    X[0, FEATURE_INDEX["new_country"]] = 1
    X[1, FEATURE_INDEX["new_ip"]] = 1
    X[2, FEATURE_INDEX["is_auth"]] = 1
    labels = np.array(["normal", "normal", "brute_force", "normal"])
    factor = clf._hard_negative_factor(X, labels)
    np.testing.assert_allclose(factor, [8.0, 2.0, 1.0, 1.0])


def test_fit_validation() -> None:
    X = np.zeros((10, len(FEATURE_NAMES)))
    with pytest.raises(ValueError):
        AttackClassifier().fit(X, [AttackType.NORMAL] * 10)
    with pytest.raises(ValueError):
        AttackClassifier().fit(X, [AttackType.NORMAL] * 9)
    with pytest.raises(RuntimeError):
        AttackClassifier().predict_proba(X)
