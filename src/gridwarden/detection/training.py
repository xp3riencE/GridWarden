"""Train the detection models on simulated traffic and evaluate the full engine.

``train_models`` is what ``DetectionEngine.bootstrap`` runs on first start (and what
``gridwarden train`` runs on demand):

1. **Training data** - ``rounds`` independent simulated days (``settings.training_seed``,
   ``training_hours``, ``training_users``) with labelled attack sessions injected.
   Several days with different populations generalise better than one longer day.
2. **Fit** - the anomaly detector on benign rows only, the attack classifier on all rows.
3. **Save** - models + manifest (hashes, feature version, sklearn version) into the
   model directory.
4. **Evaluate** - on *independent* simulated days (different seeds, hence different
   users, IPs, objects and attack sessions) the saved models are loaded into a fresh
   :class:`DetectionEngine` and the evaluation traffic is replayed through the full
   hybrid engine (rules + ML, fused). Reported:

   * per-class precision / recall / F1 of the classifier alone;
   * benign false-positive rate at the alert and block thresholds;
   * per attack type: event-level recall at the block threshold, incident-level
     detection (share of attack sessions with at least one BLOCK) and the median
     number of session events seen before the first block.

5. ``report.json`` is written next to the models and a headline summary is added to
   the manifest.
"""

from __future__ import annotations

import heapq
import json
import logging
import random
import statistics
import time
from collections import defaultdict
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np
import sklearn
from sklearn.metrics import precision_recall_fscore_support

from ..config import Settings
from ..features import FEATURE_VERSION, build_matrix, to_vector
from ..models import AccessEvent, AttackType, Verdict
from ..simulator import ATTACK_SCENARIOS, generate_dataset
from ..simulator.traffic import (
    RNG_NAMESPACE,
    _attack_start,
    default_attacks_per_type,
    simulate_normal,
)
from .anomaly import AnomalyDetector
from .classifier import AttackClassifier
from .engine import DetectionEngine, read_manifest, save_bundle, write_manifest

__all__ = ["DEFAULT_ROUNDS", "generate_sessions", "train_models"]

logger = logging.getLogger(__name__)

DEFAULT_ROUNDS = 3  # simulated training days
DEFAULT_TRAIN_ATTACKS = 8  # attack sessions per type and training day
DEFAULT_EVAL_ROUNDS = 4  # independent evaluation days
DEFAULT_EVAL_ATTACKS = 5  # attack sessions per type and evaluation day (realistic density)
MAX_ANOMALY_ROWS = 80_000  # benign rows used to fit the anomaly detector
SEED_STRIDE = 1009
EVAL_SEED_OFFSET = 100_003

TARGETS = {
    "benign_block_rate_max": 0.005,
    "benign_alert_rate_max": 0.03,
    "incident_detection_min": 0.90,
    "incident_detection_min_credential_misuse": 0.70,
    "anomaly_benign_ge_0_7_max": 0.02,
}


def _sort_key(ev: AccessEvent) -> tuple[datetime, str]:
    return ev.timestamp, ev.event_id


def generate_sessions(
    seed: int,
    hours: float = 24.0,
    n_users: int = 40,
    attacks_per_type: int | None = None,
    start: datetime | None = None,
) -> tuple[list[AccessEvent], dict[str, str]]:
    """Like :func:`generate_dataset`, but also returns ``event_id -> attack session id``.

    Produces exactly the events ``generate_dataset`` produces for the same arguments; the
    session map lets the evaluation measure incident-level detection.
    """
    if attacks_per_type is None:
        attacks_per_type = default_attacks_per_type(hours)
    normal, ctx = simulate_normal(seed, start, hours, n_users)
    sessions: dict[str, str] = {}
    attacks: list[AccessEvent] = []
    if ctx.users:
        for attack, scenario in ATTACK_SCENARIOS.items():
            for i in range(attacks_per_type):
                # Deterministic simulation RNG (same seeding as generate_dataset), not crypto.
                arng = random.Random(f"{RNG_NAMESPACE}:{seed}:attack:{attack.value}:{i}")  # noqa: S311
                events = scenario(arng, _attack_start(arng, attack, ctx), ctx)
                sid = f"{seed}:{attack.value}:{i}"
                for ev in events:
                    sessions[ev.event_id] = sid
                attacks.extend(events)
    merged = list(heapq.merge(normal, sorted(attacks, key=_sort_key), key=_sort_key))
    return merged, sessions


def _training_seeds(settings: Settings, rounds: int) -> list[int]:
    return [settings.training_seed + k * SEED_STRIDE for k in range(rounds)]


def _eval_seeds(settings: Settings, rounds: int, train: Sequence[int]) -> list[int]:
    seeds: list[int] = []
    candidate = settings.training_seed + EVAL_SEED_OFFSET
    while len(seeds) < rounds:
        if candidate not in train:
            seeds.append(candidate)
        candidate += SEED_STRIDE
    return seeds


def _rate(num: int | float, den: int | float) -> float:
    return round(float(num) / den, 6) if den else 0.0


def train_models(
    settings: Settings,
    out_dir: Path | None = None,
    *,
    rounds: int = DEFAULT_ROUNDS,
    attacks_per_type: int = DEFAULT_TRAIN_ATTACKS,
    eval_rounds: int = DEFAULT_EVAL_ROUNDS,
    eval_attacks_per_type: int = DEFAULT_EVAL_ATTACKS,
) -> dict[str, Any]:
    """Train on simulated traffic, save models + ``report.json``, return the report."""
    if rounds < 1 or eval_rounds < 1:
        raise ValueError("rounds and eval_rounds must be >= 1")
    t0 = time.perf_counter()
    out = Path(out_dir) if out_dir is not None else settings.resolved_model_dir
    window = settings.window_seconds
    hours, users = settings.training_hours, settings.training_users

    # ---- 1. training data
    train_seeds = _training_seeds(settings, rounds)
    blocks: list[np.ndarray] = []
    labels: list[AttackType] = []
    for seed in train_seeds:
        events = generate_dataset(seed=seed, hours=hours, n_users=users,
                                  attacks_per_type=attacks_per_type)
        X_day, y_day = build_matrix(events, window_seconds=window)
        blocks.append(X_day)
        labels.extend(y_day)
    X = np.vstack(blocks)
    y = np.array([lbl.value for lbl in labels])
    benign = X[y == AttackType.NORMAL.value]
    if benign.shape[0] < 200:
        raise ValueError("not enough benign training traffic; increase hours or users")
    t_data = time.perf_counter()

    # ---- 2. fit
    rng = np.random.default_rng(settings.training_seed)
    anomaly_rows = benign
    if benign.shape[0] > MAX_ANOMALY_ROWS:
        anomaly_rows = benign[rng.choice(benign.shape[0], MAX_ANOMALY_ROWS, replace=False)]
    anomaly = AnomalyDetector(random_state=settings.training_seed).fit(anomaly_rows)
    classifier = AttackClassifier(random_state=settings.training_seed).fit(X, labels)
    benign_mean = benign.mean(axis=0)
    benign_std = benign.std(axis=0)
    t_fit = time.perf_counter()

    # ---- 3. save
    trained_at = datetime.now(UTC)
    manifest = save_bundle(out, anomaly, classifier, benign_mean, benign_std,
                           trained_at=trained_at)

    # ---- 4. evaluate the full engine on independent days
    eval_seeds = _eval_seeds(settings, eval_rounds, train_seeds)
    evaluation = _evaluate(settings, out, eval_seeds, hours, users, eval_attacks_per_type)
    t_eval = time.perf_counter()

    counts = {k: int(v) for k, v in zip(*np.unique(y, return_counts=True), strict=True)}
    report: dict[str, Any] = {
        "feature_version": FEATURE_VERSION,
        "sklearn_version": sklearn.__version__,
        "trained_at": trained_at.isoformat(),
        "settings": {
            "window_seconds": window,
            "alert_threshold": settings.alert_threshold,
            "block_threshold": settings.block_threshold,
            "training_seed": settings.training_seed,
            "training_hours": hours,
            "training_users": users,
        },
        "training": {
            "seeds": train_seeds,
            "attacks_per_type": attacks_per_type,
            "rows": int(X.shape[0]),
            "benign_rows": int(benign.shape[0]),
            "anomaly_rows": int(anomaly_rows.shape[0]),
            "class_counts": counts,
        },
        **evaluation,
        "targets": TARGETS,
        "timing_seconds": {
            "data": round(t_data - t0, 2),
            "fit": round(t_fit - t_data, 2),
            "evaluation": round(t_eval - t_fit, 2),
            "total": round(t_eval - t0, 2),
        },
    }
    report["targets_met"] = _targets_met(report)
    (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True))

    manifest = read_manifest(out)  # same file we just wrote; add the headline metrics
    manifest["metrics"] = _summary(report)
    write_manifest(out, manifest)
    logger.info("training finished in %.1f s: %s", t_eval - t0, manifest["metrics"])
    return report


# ------------------------------------------------------------------------------- evaluation
def _evaluate(
    settings: Settings,
    model_dir: Path,
    seeds: Sequence[int],
    hours: float,
    users: int,
    attacks_per_type: int,
) -> dict[str, Any]:
    eval_settings = settings.model_copy(update={"auto_train": False, "model_dir": model_dir})
    y_true: list[str] = []
    y_pred: list[str] = []
    benign_n = benign_alert = benign_block = benign_anom = 0
    clean_n = clean_alert = clean_block = 0
    per_type_events: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0, 0])
    session_events: dict[str, list[Verdict]] = defaultdict(list)
    eval_events = 0
    replay_seconds = 0.0
    window = settings.window_seconds

    for seed in seeds:
        events, sessions = generate_sessions(seed, hours, users, attacks_per_type)
        eval_events += len(events)

        engine = DetectionEngine(eval_settings)
        if not engine.load_models(model_dir):
            raise RuntimeError("freshly saved models failed verification")
        t = time.perf_counter()
        detections = engine.evaluate_many(events)
        replay_seconds += time.perf_counter() - t

        # Classifier-only metrics on the very same feature vectors the engine computed.
        bundle = engine.bundle
        assert bundle is not None
        X_eval = np.vstack([to_vector(d.features) for d in detections])
        proba = bundle.classifier.predict_proba(X_eval)
        classes = [c.value for c in bundle.classifier.classes_]
        y_true.extend((ev.label or AttackType.NORMAL).value for ev in events)
        y_pred.extend(classes[i] for i in np.argmax(proba, axis=1))

        last_attack: dict[str, float] = {}
        for ev, det in zip(events, detections, strict=True):
            label = (ev.label or AttackType.NORMAL).value
            ts = ev.timestamp.timestamp()
            if label == AttackType.NORMAL.value:
                alerted = det.verdict is not Verdict.ALLOW
                blocked = det.verdict is Verdict.BLOCK
                benign_n += 1
                benign_alert += alerted
                benign_block += blocked
                benign_anom += det.anomaly_score >= 0.7
                # Benign requests of a principal whose key is being abused right now share
                # its behavioural window with the attacker; reported separately.
                if ts - last_attack.get(ev.principal, -1e18) > window:
                    clean_n += 1
                    clean_alert += alerted
                    clean_block += blocked
                continue
            last_attack[ev.principal] = ts
            stats = per_type_events[label]
            stats[0] += 1
            stats[1] += det.verdict is Verdict.BLOCK
            stats[2] += det.verdict is not Verdict.ALLOW
            stats[3] += det.verdict is Verdict.BLOCK and det.attack_type.value == label
            session_events[sessions[ev.event_id]].append(det.verdict)

    precision, recall, f1, support = precision_recall_fscore_support(
        y_true, y_pred, labels=[a.value for a in AttackType], average=None, zero_division=0
    )
    classifier_metrics = {
        a.value: {"precision": round(float(p), 4), "recall": round(float(r), 4),
                  "f1": round(float(f), 4), "support": int(s)}
        for a, p, r, f, s in zip(AttackType, precision, recall, f1, support, strict=True)
    }
    classifier_metrics["macro_f1"] = round(float(np.mean(f1)), 4)

    sessions_by_type: dict[str, list[list[Verdict]]] = defaultdict(list)
    for sid, verdicts in session_events.items():
        sessions_by_type[sid.split(":")[1]].append(verdicts)
    attacks: dict[str, Any] = {}
    for attack in AttackType:
        if attack is AttackType.NORMAL:
            continue
        n_ev, n_block, n_alert, n_typed = per_type_events[attack.value]
        sess = sessions_by_type.get(attack.value, [])
        firsts = [next(i for i, v in enumerate(vs) if v is Verdict.BLOCK)
                  for vs in sess if Verdict.BLOCK in vs]
        attacks[attack.value] = {
            "events": n_ev,
            "event_recall_block": _rate(n_block, n_ev),
            "event_recall_alert": _rate(n_alert, n_ev),
            "blocked_with_correct_type": _rate(n_typed, n_block),
            "sessions": len(sess),
            "sessions_blocked": len(firsts),
            "incident_detection": _rate(len(firsts), len(sess)),
            "incident_alerted": _rate(sum(1 for vs in sess
                                          if any(v is not Verdict.ALLOW for v in vs)),
                                      len(sess)),
            "median_events_before_first_block": (
                float(statistics.median(firsts)) if firsts else None
            ),
            "max_events_before_first_block": max(firsts) if firsts else None,
        }

    return {
        "evaluation": {
            "seeds": list(seeds),
            "attacks_per_type": attacks_per_type,
            "events": eval_events,
            "benign_events": benign_n,
            "replay_seconds": round(replay_seconds, 2),
            "replay_ms_per_event": round(1000 * replay_seconds / max(eval_events, 1), 4),
        },
        "classifier": classifier_metrics,
        "benign": {
            "events": benign_n,
            "alert_rate": _rate(benign_alert, benign_n),
            "block_rate": _rate(benign_block, benign_n),
            "uncontaminated_events": clean_n,
            "uncontaminated_alert_rate": _rate(clean_alert, clean_n),
            "uncontaminated_block_rate": _rate(clean_block, clean_n),
        },
        "anomaly": {"benign_rate_ge_0_7": _rate(benign_anom, benign_n)},
        "attacks": attacks,
    }


def _targets_met(report: dict[str, Any]) -> dict[str, bool]:
    t = TARGETS
    met = {
        "benign_block_rate": report["benign"]["block_rate"] < t["benign_block_rate_max"],
        "benign_alert_rate": report["benign"]["alert_rate"] < t["benign_alert_rate_max"],
        "anomaly_calibration": (
            report["anomaly"]["benign_rate_ge_0_7"] < t["anomaly_benign_ge_0_7_max"]
        ),
    }
    for attack, stats in report["attacks"].items():
        floor = (t["incident_detection_min_credential_misuse"]
                 if attack == AttackType.CREDENTIAL_MISUSE.value
                 else t["incident_detection_min"])
        met[f"incident_detection_{attack}"] = (
            stats["sessions"] == 0 or stats["incident_detection"] >= floor
        )
    return met


def _summary(report: dict[str, Any]) -> dict[str, Any]:
    return {
        "benign_alert_rate": report["benign"]["alert_rate"],
        "benign_block_rate": report["benign"]["block_rate"],
        "classifier_macro_f1": report["classifier"]["macro_f1"],
        "incident_detection": {k: v["incident_detection"]
                               for k, v in report["attacks"].items()},
        "event_recall_block": {k: v["event_recall_block"]
                               for k, v in report["attacks"].items()},
        "targets_met": all(report["targets_met"].values()),
    }
