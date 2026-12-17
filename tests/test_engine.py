"""Tests for the hybrid detection engine: fusion, verdicts, model integrity, speed."""

from __future__ import annotations

import json
import shutil
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import numpy as np
import pytest

import jyuneslymer.detection.engine as engine_mod
from jyuneslymer.config import Settings
from jyuneslymer.detection import training
from jyuneslymer.detection.anomaly import AnomalyDetector
from jyuneslymer.detection.classifier import AttackClassifier
from jyuneslymer.detection.engine import (
    ANOMALY_FILE,
    CLASSIFIER_FILE,
    MANIFEST_FILE,
    DetectionEngine,
    ModelLoadError,
    _MlScores,
    load_bundle,
    save_bundle,
)
from jyuneslymer.features import FEATURE_NAMES, FEATURE_VERSION, build_matrix
from jyuneslymer.models import AccessEvent, Action, AttackType, Verdict
from jyuneslymer.simulator import generate_dataset

T0 = datetime(2025, 3, 3, 10, 0, tzinfo=UTC)


def make_settings(tmp: Path, **kw: object) -> Settings:
    return Settings(data_dir=tmp, auto_train=False, **kw)


def auth_failure(i: int, ip: str = "198.51.100.9") -> AccessEvent:
    return AccessEvent(timestamp=T0 + timedelta(seconds=i), principal="anonymous",
                       source_ip=ip, action=Action.AUTH, success=False, bucket="finance")


def read(i: int, principal: str = "0123456789ab", ip: str = "192.0.2.10") -> AccessEvent:
    return AccessEvent(timestamp=T0 + timedelta(seconds=30 * i), principal=principal,
                       source_ip=ip, action=Action.READ, bucket="finance",
                       object_key=f"reports/r{i % 7}.pdf", bytes_transferred=20_000,
                       country="TR")


@pytest.fixture(scope="module")
def model_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Small but real models, saved with a manifest."""
    events = generate_dataset(seed=41, hours=8.0, n_users=24, attacks_per_type=3)
    X, y = build_matrix(events)
    benign = X[np.array([lbl is AttackType.NORMAL for lbl in y])]
    anomaly = AnomalyDetector(n_estimators=50, ae_max_iter=20, random_state=2).fit(benign)
    clf = AttackClassifier(max_iter=60, random_state=2).fit(X, y)
    out = tmp_path_factory.mktemp("models")
    save_bundle(out, anomaly, clf, benign.mean(axis=0), benign.std(axis=0))
    return out


@pytest.fixture(scope="module")
def eval_events() -> list[AccessEvent]:
    return generate_dataset(seed=42, hours=4.0, n_users=24, attacks_per_type=1)


def copy_models(src: Path, dst: Path) -> Path:
    dst.mkdir(parents=True, exist_ok=True)
    for name in (ANOMALY_FILE, CLASSIFIER_FILE, MANIFEST_FILE):
        shutil.copy2(src / name, dst / name)
    return dst


# ----------------------------------------------------------------------------- rules-only mode
def test_rules_only_mode_blocks_brute_force(tmp_path: Path) -> None:
    engine = DetectionEngine(make_settings(tmp_path))
    assert not engine.models_ready
    first = engine.evaluate(auth_failure(0))
    assert first.verdict is Verdict.ALLOW
    assert any("rules-only" in r for r in first.reasons)
    detections = [engine.evaluate(auth_failure(i)) for i in range(1, 12)]
    assert detections[-1].verdict is Verdict.BLOCK
    assert detections[-1].attack_type is AttackType.BRUTE_FORCE
    assert detections[-1].rule_hits and detections[-1].risk_score >= 80
    assert detections[-1].features["ip_failures_window"] == 12


def test_rules_only_mode_allows_benign(tmp_path: Path) -> None:
    engine = DetectionEngine(make_settings(tmp_path))
    det = engine.evaluate(read(0))
    assert det.verdict is Verdict.ALLOW
    assert det.attack_type is AttackType.NORMAL
    assert det.event_id and set(det.features) == set(FEATURE_NAMES)
    assert engine.model_info()["mode"] == "rules-only"


@pytest.mark.parametrize(
    ("alert", "block", "expected"),
    [(50.0, 80.0, Verdict.BLOCK), (50.0, 90.0, Verdict.ALERT), (90.0, 95.0, Verdict.ALLOW)],
)
def test_verdict_follows_thresholds(tmp_path: Path, alert: float, block: float,
                                    expected: Verdict) -> None:
    # 7 failures from one IP -> BF-001 (HIGH, risk 82).
    engine = DetectionEngine(make_settings(tmp_path, alert_threshold=alert,
                                           block_threshold=block))
    det = [engine.evaluate(auth_failure(i)) for i in range(7)][-1]
    assert det.risk_score == pytest.approx(82.0)
    assert det.verdict is expected


def test_invalid_thresholds_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        DetectionEngine(make_settings(tmp_path, alert_threshold=90, block_threshold=80))


# ----------------------------------------------------------------------------- hybrid mode
def test_models_load_and_hybrid_evaluation(model_dir: Path, tmp_path: Path,
                                           eval_events: list[AccessEvent]) -> None:
    engine = DetectionEngine(make_settings(tmp_path))
    assert engine.load_models(model_dir)
    assert engine.models_ready
    info = engine.model_info()
    assert info["mode"] == "hybrid" and info["feature_version"] == FEATURE_VERSION
    assert info["trained_at"]
    dets = [engine.evaluate(ev) for ev in eval_events]
    assert all(0.0 <= d.risk_score <= 100.0 for d in dets)
    assert all(0.0 <= d.anomaly_score <= 1.0 for d in dets)
    assert any("AI classifier" in r for r in dets[0].reasons)
    blocked = [d for d, ev in zip(dets, eval_events, strict=True)
               if ev.label is not AttackType.NORMAL and d.verdict is Verdict.BLOCK]
    assert blocked, "the engine should block some attack events"
    assert any(r.startswith("Most unusual features") for r in blocked[0].reasons)
    benign = [d for d, ev in zip(dets, eval_events, strict=True)
              if ev.label is AttackType.NORMAL]
    assert np.mean([d.verdict is Verdict.BLOCK for d in benign]) < 0.02


def test_evaluate_many_matches_evaluate(model_dir: Path, tmp_path: Path,
                                        eval_events: list[AccessEvent]) -> None:
    one = DetectionEngine(make_settings(tmp_path))
    many = DetectionEngine(make_settings(tmp_path))
    assert one.load_models(model_dir) and many.load_models(model_dir)
    events = eval_events[:1500]
    a = [one.evaluate(ev) for ev in events]
    b = many.evaluate_many(events)
    assert [d.verdict for d in a] == [d.verdict for d in b]
    np.testing.assert_allclose([d.risk_score for d in a], [d.risk_score for d in b], atol=1e-6)
    assert [d.attack_type for d in a] == [d.attack_type for d in b]


def test_ml_only_block_requires_persistence(model_dir: Path, tmp_path: Path,
                                            monkeypatch: pytest.MonkeyPatch) -> None:
    engine = DetectionEngine(make_settings(tmp_path))
    assert engine.load_models(model_dir)
    hot = _MlScores(p_attack=0.99, anomaly=0.95, anomaly_if=0.9, anomaly_ae=0.95,
                    top_class=AttackType.DATA_EXFILTRATION, top_conf=0.99,
                    probs={"normal": 0.01, "data_exfiltration": 0.99})
    monkeypatch.setattr(DetectionEngine, "_score_one", classmethod(lambda cls, b, f: hot))
    verdicts = [engine.evaluate(read(i)) for i in range(4)]
    assert [d.verdict for d in verdicts] == [Verdict.ALERT, Verdict.ALERT, Verdict.BLOCK,
                                             Verdict.BLOCK]
    assert any("deferred" in r for r in verdicts[0].reasons)
    assert verdicts[0].risk_score < 80 <= verdicts[2].risk_score
    assert verdicts[2].attack_type is AttackType.DATA_EXFILTRATION
    assert verdicts[2].attack_confidence == pytest.approx(0.99)


def test_ml_failure_degrades_to_rules_and_flags(model_dir: Path, tmp_path: Path,
                                                monkeypatch: pytest.MonkeyPatch) -> None:
    engine = DetectionEngine(make_settings(tmp_path))
    assert engine.load_models(model_dir)

    def boom(cls: type, bundle: object, features: object) -> _MlScores:
        raise RuntimeError("simulated model failure")

    monkeypatch.setattr(DetectionEngine, "_score_one", classmethod(boom))
    det = engine.evaluate(read(0))
    assert det.verdict is Verdict.ALERT
    assert any("ML scoring failed" in r for r in det.reasons)


def test_concurrent_evaluation_is_safe(model_dir: Path, tmp_path: Path,
                                       eval_events: list[AccessEvent]) -> None:
    engine = DetectionEngine(make_settings(tmp_path))
    assert engine.load_models(model_dir)
    errors: list[BaseException] = []
    chunks = [eval_events[i::4][:150] for i in range(4)]

    def worker(chunk: list[AccessEvent]) -> None:
        try:
            for ev in chunk:
                engine.evaluate(ev)
        except BaseException as exc:  # pragma: no cover - reported below
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(c,)) for c in chunks]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors


def test_latency_under_5ms_per_event(model_dir: Path, tmp_path: Path,
                                     eval_events: list[AccessEvent]) -> None:
    engine = DetectionEngine(make_settings(tmp_path))
    assert engine.load_models(model_dir)
    for ev in eval_events[:100]:  # warm-up
        engine.evaluate(ev)
    sample = eval_events[100:1600]
    start = time.perf_counter()
    for ev in sample:
        engine.evaluate(ev)
    per_event = (time.perf_counter() - start) / len(sample)
    assert per_event < 0.005, f"{per_event * 1000:.2f} ms per event"


# ----------------------------------------------------------------------------- integrity
def test_tampered_model_file_is_rejected_and_never_unpickled(
    model_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    models = copy_models(model_dir, tmp_path / "models")
    blob = bytearray((models / CLASSIFIER_FILE).read_bytes())
    blob[len(blob) // 2] ^= 0xFF
    (models / CLASSIFIER_FILE).write_bytes(bytes(blob))

    loaded: list[int] = []
    real_load = engine_mod.joblib.load

    def spy(fileobj: object, *a: object, **kw: object) -> object:
        loaded.append(1)
        return real_load(fileobj, *a, **kw)

    monkeypatch.setattr(engine_mod.joblib, "load", spy)
    with pytest.raises(ModelLoadError, match="hash mismatch"):
        load_bundle(models)
    engine = DetectionEngine(make_settings(tmp_path, model_dir=models))
    assert engine.load_models() is False
    assert not engine.models_ready
    assert "hash mismatch" in engine.model_info()["load_error"]
    # Only the intact anomaly file (verified first) was unpickled, once per load attempt;
    # the tampered classifier never reached joblib.
    assert len(loaded) == 2
    loaded.clear()
    (models / ANOMALY_FILE).write_bytes(b"\x00" + (models / ANOMALY_FILE).read_bytes())
    with pytest.raises(ModelLoadError, match="hash mismatch"):
        load_bundle(models)
    assert loaded == []


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [("feature_version", FEATURE_VERSION + 99, "feature version"),
     ("sklearn_version", "0.0.1", "scikit-learn version"),
     ("feature_names", ["x"], "feature layout"),
     ("format", "something-else", "manifest format")],
)
def test_incompatible_manifest_is_rejected(model_dir: Path, tmp_path: Path, field: str,
                                           value: object, message: str) -> None:
    models = copy_models(model_dir, tmp_path / "models")
    manifest = json.loads((models / MANIFEST_FILE).read_text())
    manifest[field] = value
    (models / MANIFEST_FILE).write_text(json.dumps(manifest))
    with pytest.raises(ModelLoadError, match=message):
        load_bundle(models)


def test_missing_or_garbage_manifest(tmp_path: Path, model_dir: Path) -> None:
    with pytest.raises(ModelLoadError, match="missing"):
        load_bundle(tmp_path / "nothing-here")
    models = copy_models(model_dir, tmp_path / "models")
    (models / MANIFEST_FILE).write_text("{not json")
    with pytest.raises(ModelLoadError, match="JSON"):
        load_bundle(models)


def test_symlinked_model_file_is_refused(model_dir: Path, tmp_path: Path) -> None:
    models = copy_models(model_dir, tmp_path / "models")
    real = tmp_path / "elsewhere.joblib"
    (models / CLASSIFIER_FILE).rename(real)
    (models / CLASSIFIER_FILE).symlink_to(real)
    with pytest.raises(ModelLoadError, match="symlink"):
        load_bundle(models)


# ----------------------------------------------------------------------------- bootstrap
def test_bootstrap_loads_existing_models(model_dir: Path, tmp_path: Path) -> None:
    models = copy_models(model_dir, tmp_path / "models")
    engine = DetectionEngine(make_settings(tmp_path, model_dir=models))
    engine.bootstrap()
    assert engine.models_ready


def test_bootstrap_without_models_and_auto_train_off_is_rules_only(tmp_path: Path) -> None:
    engine = DetectionEngine(make_settings(tmp_path))
    engine.bootstrap()
    assert not engine.models_ready
    assert engine.evaluate(read(0)).verdict is Verdict.ALLOW


def test_bootstrap_trains_when_models_are_missing(model_dir: Path, tmp_path: Path,
                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[Path] = []

    def fake_train(settings: Settings, out_dir: Path | None = None) -> dict:
        assert out_dir is not None
        calls.append(out_dir)
        copy_models(model_dir, out_dir)
        return {}

    monkeypatch.setattr(training, "train_models", fake_train)
    settings = Settings(data_dir=tmp_path, auto_train=True)
    engine = DetectionEngine(settings)
    engine.bootstrap()
    assert calls == [settings.resolved_model_dir]
    assert engine.models_ready


def test_bootstrap_retrains_over_tampered_models(model_dir: Path, tmp_path: Path,
                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    settings = Settings(data_dir=tmp_path, auto_train=True)
    models = copy_models(model_dir, settings.resolved_model_dir)
    (models / ANOMALY_FILE).write_bytes(b"tampered")
    monkeypatch.setattr(training, "train_models",
                        lambda s, out_dir=None: copy_models(model_dir, out_dir) and {})
    engine = DetectionEngine(settings)
    engine.bootstrap()
    assert engine.models_ready


def test_failed_auth_does_not_preload_suspicion_on_claimed_key() -> None:
    # Failed authentications only *claim* a key id; they count against the source IP.
    tracker = engine_mod._SuspicionTracker(window_seconds=300)
    victim = "0123456789ab"
    for i in range(5):
        tracker.record(AccessEvent(timestamp=T0 + timedelta(seconds=i), principal=victim,
                                   source_ip=f"203.0.113.{i}", action=Action.AUTH,
                                   success=False))
    assert tracker.prior(read(1, principal=victim)) == 0
    attacker_retry = AccessEvent(timestamp=T0 + timedelta(seconds=9), principal=victim,
                                 source_ip="203.0.113.4", action=Action.AUTH, success=False)
    assert tracker.prior(attacker_retry) == 1
    tracker.record(read(2, principal=victim))  # verified activity still counts per key
    assert tracker.prior(read(3, principal=victim, ip="192.0.2.99")) == 1


# ----------------------------------------------------------------------------- review fixes
def _hot(p_attack: float, top: AttackType = AttackType.DATA_EXFILTRATION,
         anomaly: float = 0.3, **probs: float) -> _MlScores:
    return _MlScores(p_attack=p_attack, anomaly=anomaly, anomaly_if=anomaly,
                     anomaly_ae=anomaly, top_class=top, top_conf=p_attack,
                     probs={"normal": 1 - p_attack, top.value: p_attack, **probs})


def _established_engine(tmp_path: Path) -> DetectionEngine:
    engine = DetectionEngine(make_settings(tmp_path))
    for i in range(30):
        engine.evaluate(read(i))
    return engine


def test_alerted_requests_do_not_build_location_trust(tmp_path: Path,
                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    # Regression (prime then wait): only requests the engine allowed without an alert count
    # towards trusting a new location.
    engine = _established_engine(tmp_path)
    engine.install_models(object())  # type: ignore[arg-type]  # scoring is patched
    monkeypatch.setattr(DetectionEngine, "_score_one", classmethod(lambda c, b, f: _hot(0.7)))
    monkeypatch.setattr(engine_mod, "_top_deviations", lambda f, b: [])
    attacker = "203.0.113.66"
    t = T0 + timedelta(days=1)
    for i in range(30):  # every request from there raises an alert
        ev = read(0, ip=attacker).model_copy(update={"timestamp": t + timedelta(minutes=20 * i)})
        assert engine.evaluate(ev).verdict is not Verdict.ALLOW
    later = read(0, ip=attacker).model_copy(update={"timestamp": t + timedelta(hours=20)})
    assert engine.evaluate(later).features["new_ip"] == 1.0


def test_clean_requests_build_location_trust(tmp_path: Path) -> None:
    engine = _established_engine(tmp_path)  # rules-only: plain reads are allowed
    t = T0 + timedelta(days=1)
    office = "203.0.113.80"
    for i in range(14):
        ev = read(i, ip=office).model_copy(update={"timestamp": t + timedelta(minutes=30 * i)})
        engine.evaluate(ev)
    later = read(0, ip=office).model_copy(update={"timestamp": t + timedelta(hours=8)})
    assert engine.evaluate(later).features["new_ip"] == 0.0


def test_persistent_alerts_from_untrusted_location_escalate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = _established_engine(tmp_path)
    engine.install_models(object())  # type: ignore[arg-type]
    monkeypatch.setattr(DetectionEngine, "_score_one", classmethod(lambda c, b, f: _hot(0.65)))
    monkeypatch.setattr(engine_mod, "_top_deviations", lambda f, b: [])
    t = T0 + timedelta(days=1)
    verdicts = []
    for i in range(8):
        ev = read(i, ip="203.0.113.66").model_copy(
            update={"timestamp": t + timedelta(seconds=20 * i)})
        verdicts.append(engine.evaluate(ev))
    # ESCALATION_MIN_PRIOR earlier alerts, then the next one escalates
    assert [d.verdict for d in verdicts[:5]] == [Verdict.ALERT] * 5
    assert verdicts[5].verdict is Verdict.BLOCK
    assert any(r.startswith("Escalated") for r in verdicts[5].reasons)
    # The same stream from the key's usual address is not escalated.
    home = DetectionEngine(make_settings(tmp_path))
    home.install_models(object())  # type: ignore[arg-type]
    out = [home.evaluate(read(i)) for i in range(40)]
    assert all(d.verdict is Verdict.ALERT for d in out)


def test_blocked_delete_is_never_attributed_to_exfiltration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The attribution decides containment: a destructive attack locks the bucket.
    engine = DetectionEngine(make_settings(tmp_path))
    engine.install_models(object())  # type: ignore[arg-type]
    scores = _hot(0.99, anomaly=0.95, mass_deletion=0.004, ransomware=0.001)
    monkeypatch.setattr(DetectionEngine, "_score_one", classmethod(lambda c, b, f: scores))
    monkeypatch.setattr(engine_mod, "_top_deviations", lambda f, b: [])
    dets = [engine.evaluate(AccessEvent(timestamp=T0 + timedelta(seconds=i),
                                        principal="0123456789ab", source_ip="192.0.2.10",
                                        action=Action.DELETE, bucket="finance",
                                        object_key=f"doc-{i}"))
            for i in range(4)]
    assert dets[-1].verdict is Verdict.BLOCK
    assert dets[-1].attack_type is AttackType.MASS_DELETION
    reads = engine.evaluate(read(99))
    assert reads.attack_type is AttackType.DATA_EXFILTRATION


def test_evaluate_many_matches_evaluate_across_trust_transitions(tmp_path: Path) -> None:
    # Verdict feedback is applied per chunk in evaluate_many; trust only counts verdicts
    # older than TRUST_CONFIRM_LAG, so both paths agree even when a location becomes
    # trusted in the middle of the batch.
    events = [read(i) for i in range(30)]
    t = T0 + timedelta(days=1)
    events += [read(i, ip="203.0.113.80").model_copy(
        update={"timestamp": t + timedelta(minutes=17 * i)}) for i in range(60)]
    one = DetectionEngine(make_settings(tmp_path))
    many = DetectionEngine(make_settings(tmp_path))
    a = [one.evaluate(ev) for ev in events]
    b = many.evaluate_many(events)
    assert [d.features["new_ip"] for d in a] == [d.features["new_ip"] for d in b]
    assert {d.features["new_ip"] for d in a[30:]} == {0.0, 1.0}
