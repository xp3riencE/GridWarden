"""Tests for model training and the evaluation report."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from jyuneslymer.config import Settings
from jyuneslymer.detection import train_models
from jyuneslymer.detection.engine import MANIFEST_FILE, DetectionEngine, load_bundle
from jyuneslymer.detection.training import _eval_seeds, _training_seeds, generate_sessions
from jyuneslymer.features import FEATURE_VERSION
from jyuneslymer.models import AttackType
from jyuneslymer.simulator import generate_dataset


@pytest.fixture(scope="module")
def trained(tmp_path_factory: pytest.TempPathFactory) -> tuple[Settings, dict]:
    data_dir = tmp_path_factory.mktemp("data")
    settings = Settings(data_dir=data_dir, training_hours=4.0, training_users=14,
                        auto_train=False)
    report = train_models(settings, rounds=1, attacks_per_type=2, eval_rounds=1,
                          eval_attacks_per_type=1)
    return settings, report


def test_report_has_expected_structure(trained: tuple[Settings, dict]) -> None:
    _, report = trained
    for key in ("feature_version", "trained_at", "sklearn_version", "settings", "training",
                "evaluation", "classifier", "benign", "anomaly", "attacks", "targets",
                "targets_met", "timing_seconds"):
        assert key in report, key
    assert report["feature_version"] == FEATURE_VERSION
    for attack in AttackType:
        stats = report["classifier"][attack.value]
        assert set(stats) == {"precision", "recall", "f1", "support"}
    assert 0.0 <= report["classifier"]["macro_f1"] <= 1.0
    for key in ("alert_rate", "block_rate", "uncontaminated_alert_rate",
                "uncontaminated_block_rate"):
        assert 0.0 <= report["benign"][key] <= 1.0
    assert report["benign"]["block_rate"] <= report["benign"]["alert_rate"]
    attacks = report["attacks"]
    assert set(attacks) == {a.value for a in AttackType if a is not AttackType.NORMAL}
    for stats in attacks.values():
        for key in ("events", "event_recall_block", "event_recall_alert", "sessions",
                    "sessions_blocked", "incident_detection",
                    "median_events_before_first_block"):
            assert key in stats
        assert stats["sessions"] == 1
    assert "benign_rate_ge_0_7" in report["anomaly"]


def test_models_report_and_manifest_are_written(trained: tuple[Settings, dict]) -> None:
    settings, report = trained
    model_dir = settings.resolved_model_dir
    on_disk = json.loads((model_dir / "report.json").read_text())
    assert on_disk["trained_at"] == report["trained_at"]
    manifest = json.loads((model_dir / MANIFEST_FILE).read_text())
    assert manifest["feature_version"] == FEATURE_VERSION
    assert set(manifest["files"]) == {"anomaly.joblib", "classifier.joblib"}
    assert "incident_detection" in manifest["metrics"]
    bundle = load_bundle(model_dir)  # hashes still valid after the metrics update
    assert bundle.manifest["metrics"] == manifest["metrics"]
    engine = DetectionEngine(settings)
    engine.bootstrap()
    assert engine.models_ready
    assert engine.model_info()["metrics"]["classifier_macro_f1"] == (
        report["classifier"]["macro_f1"]
    )


def test_small_training_still_detects_attacks(trained: tuple[Settings, dict]) -> None:
    _, report = trained
    detected = [s["incident_detection"] for s in report["attacks"].values()]
    assert sum(detected) >= 4  # 6 sessions, tiny training set: most are still blocked
    assert report["benign"]["block_rate"] < 0.03


def test_generate_sessions_matches_generate_dataset() -> None:
    events, sessions = generate_sessions(seed=5, hours=3.0, n_users=12, attacks_per_type=1)
    reference = generate_dataset(seed=5, hours=3.0, n_users=12, attacks_per_type=1)
    assert [e.event_id for e in events] == [e.event_id for e in reference]
    attack_ids = {e.event_id for e in events if e.label is not AttackType.NORMAL}
    assert set(sessions) == attack_ids
    assert len(set(sessions.values())) == 6


def test_evaluation_seeds_are_independent() -> None:
    settings = Settings(training_seed=7)
    train = _training_seeds(settings, 5)
    evaluation = _eval_seeds(settings, 5, train)
    assert len(set(train)) == 5 and len(set(evaluation)) == 5
    assert not set(train) & set(evaluation)


def test_invalid_rounds(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        train_models(Settings(data_dir=tmp_path), rounds=0)
