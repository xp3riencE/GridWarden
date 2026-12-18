"""The hybrid detection engine: rules + anomaly detection + attack classifier.

For every access event the engine

1. updates its behavioural state and extracts features (:class:`FeatureExtractor`);
2. runs the explainable rules (:class:`RuleEngine`);
3. scores the event with the ML models (if loaded): the supervised classifier gives
   ``p_attack = 1 - P(normal)`` and the most likely attack class, the anomaly detector a
   benign-calibrated anomaly score in ``[0, 1]``;
4. fuses everything into a 0..100 risk score and a verdict.

Fusion
------
* ``rule_risk``: the most severe rule hit, mapped CRITICAL 95, HIGH 82, MEDIUM 60, LOW 35.
* ``ml_risk = 100 * (0.6 * p_attack + 0.4 * anomaly)`` plus an *agreement boost* of up to
  ``AGREEMENT_BOOST`` points when both the classifier (``p_attack >= 0.5``) and the
  anomaly detector (``anomaly >= 0.6``) independently flag the event.
* ``risk = clip(max(rule_risk, ml_risk), 0, 100)``; the verdict is BLOCK at or above
  ``settings.block_threshold``, ALERT at or above ``settings.alert_threshold``.
* **Persistence for ML-only blocks.** A HIGH/CRITICAL rule blocks immediately. When only
  the models push the risk over the block threshold, the engine blocks only once the
  behaviour persists: at least ``ML_BLOCK_MIN_PRIOR`` earlier suspicious (>= alert)
  events from the same principal or source IP within the window, where a MEDIUM rule
  hit on the current event counts as one. Until then the risk is capped just below the
  block threshold (verdict ALERT). One odd request - a mistyped key, the first request
  from a hotel network - therefore raises an alert, never an automatic ban.
* **Escalation.** A run of alerts is an attack in progress even if no single request
  crosses the block threshold: when the event comes from a location the key has not earned
  trust for (``new_ip`` / ``new_country``), the classifier gives ``p_attack >=
  ESCALATION_P_ATTACK`` and at least ``ESCALATION_MIN_PRIOR`` earlier suspicious events from
  the same principal or source IP fall in the window, the risk is raised to the block
  threshold (slow, low-volume exfiltration with a stolen key).
* **Verdict feedback.** Only requests that end ALLOW (no alert) count towards the trust of
  a new location (:meth:`FeatureExtractor.confirm`).
* Without models (or if scoring fails for an event) the engine evaluates with the rules
  only and says so in the reasons; a scoring failure additionally raises the risk to the
  alert threshold so that a human reviews the event (degraded, never silent).

Model files
-----------
Models are stored with joblib in ``settings.resolved_model_dir`` next to a
``manifest.json`` that records the feature version, the scikit-learn version, the training
time and the SHA-256 of every model file. On load the engine refuses (treats as missing)
any model whose hash, feature version or scikit-learn version does not match, and never
unpickles a file whose hash does not match. joblib uses pickle, so the model directory must
be a trusted location writable only by the service account: the manifest protects against
corruption, partial writes and swapped files, not against an attacker who can rewrite both
the models and the manifest.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import logging
import math
import os
import tempfile
import threading
from collections import OrderedDict, deque
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import sklearn

from ..config import Settings
from ..features import (
    FEATURE_NAMES,
    FEATURE_VERSION,
    TRUST_CONFIRM_LAG,
    FeatureExtractor,
    to_vector,
)
from ..models import AccessEvent, Action, AttackType, Detection, RuleHit, Severity, Verdict
from .anomaly import AnomalyDetector
from .classifier import AttackClassifier
from .rules import SEVERITY_RANK, RuleEngine

__all__ = [
    "ANOMALY_FILE",
    "CLASSIFIER_FILE",
    "MANIFEST_FILE",
    "DetectionEngine",
    "ModelBundle",
    "ModelLoadError",
    "load_bundle",
    "save_bundle",
]

logger = logging.getLogger(__name__)

ANOMALY_FILE = "anomaly.joblib"
CLASSIFIER_FILE = "classifier.joblib"
MANIFEST_FILE = "manifest.json"
MANIFEST_FORMAT = "gridwarden-models"
# Manifest format name written by v0.1.0 (JyuneslyMer); such model bundles still load.
LEGACY_MANIFEST_FORMAT = "jyuneslymer-models"
_ACCEPTED_MANIFEST_FORMATS = frozenset({MANIFEST_FORMAT, LEGACY_MANIFEST_FORMAT})
MANIFEST_FORMAT_VERSION = 1
MAX_MANIFEST_BYTES = 1 << 20
MAX_MODEL_BYTES = 512 << 20

RULE_RISK: dict[Severity, float] = {
    Severity.CRITICAL: 95.0,
    Severity.HIGH: 82.0,
    Severity.MEDIUM: 60.0,
    Severity.LOW: 35.0,
}
W_CLASSIFIER = 0.6
W_ANOMALY = 0.4
AGREEMENT_BOOST = 15.0
AGREEMENT_P_ATTACK = 0.5
AGREEMENT_ANOMALY = 0.6
TOP_DEVIATIONS = 3
ML_BLOCK_MIN_PRIOR = 2
# Escalation: a stream of alerts from an untrusted (novel) location that the classifier
# agrees with is an attack in progress even when no single request crosses the block
# threshold (slow, low-volume exfiltration with a stolen key).
ESCALATION_MIN_PRIOR = 5
ESCALATION_P_ATTACK = 0.5
MAX_TRACKED_SOURCES = 100_000
# evaluate_many scores events in chunks spanning less than the trust confirmation lag, so
# the verdict feedback (FeatureExtractor.confirm) is applied exactly as in evaluate().
BATCH_SPAN_SECONDS = TRUST_CONFIRM_LAG / 2


class ModelLoadError(Exception):
    """Model files are missing, incompatible or failed integrity verification."""


@dataclass(frozen=True, slots=True)
class ModelBundle:
    """Everything the ML half of the engine needs. Immutable once built."""

    anomaly: AnomalyDetector
    classifier: AttackClassifier
    benign_mean: np.ndarray  # per FEATURE_NAMES column, from benign training rows
    benign_std: np.ndarray
    manifest: dict[str, Any] = field(default_factory=dict)


# --------------------------------------------------------------------------------- persistence
def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _atomic_write(path: Path, data: bytes) -> None:
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _dump_bytes(obj: object) -> bytes:
    buf = io.BytesIO()
    joblib.dump(obj, buf, compress=3)
    return buf.getvalue()


def save_bundle(
    out_dir: Path,
    anomaly: AnomalyDetector,
    classifier: AttackClassifier,
    benign_mean: np.ndarray,
    benign_std: np.ndarray,
    *,
    trained_at: datetime | None = None,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Write both models and the manifest (last, atomically) into ``out_dir``."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    files: dict[str, str] = {}
    for name, obj in ((ANOMALY_FILE, anomaly), (CLASSIFIER_FILE, classifier)):
        data = _dump_bytes(obj)
        _atomic_write(out_dir / name, data)
        files[name] = _sha256(data)
    manifest: dict[str, Any] = {
        "format": MANIFEST_FORMAT,
        "format_version": MANIFEST_FORMAT_VERSION,
        "feature_version": FEATURE_VERSION,
        "feature_names": list(FEATURE_NAMES),
        "sklearn_version": sklearn.__version__,
        "trained_at": (trained_at or datetime.now(UTC)).isoformat(),
        "files": files,
        "classes": [c.value for c in classifier.classes_],
        "benign_profile": {
            "mean": [float(v) for v in benign_mean],
            "std": [float(v) for v in benign_std],
        },
    }
    if extra:
        manifest.update({k: v for k, v in extra.items() if k not in manifest})
    write_manifest(out_dir, manifest)
    return manifest


def write_manifest(out_dir: Path, manifest: Mapping[str, Any]) -> None:
    data = json.dumps(manifest, indent=2, sort_keys=True).encode()
    _atomic_write(Path(out_dir) / MANIFEST_FILE, data)


def _read_regular_file(path: Path, limit: int) -> bytes:
    if path.is_symlink():
        raise ModelLoadError(f"{path.name} is a symlink; refusing to follow it")
    if not path.is_file():
        raise ModelLoadError(f"{path.name} is missing")
    size = path.stat().st_size
    if size > limit:
        raise ModelLoadError(f"{path.name} is too large ({size} bytes)")
    with path.open("rb") as fh:
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise ModelLoadError(f"{path.name} is too large")
    return data


def read_manifest(model_dir: Path) -> dict[str, Any]:
    raw = _read_regular_file(Path(model_dir) / MANIFEST_FILE, MAX_MANIFEST_BYTES)
    try:
        manifest = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ModelLoadError("manifest is not valid JSON") from exc
    if not isinstance(manifest, dict):
        raise ModelLoadError("manifest is not a JSON object")
    return manifest


def load_bundle(model_dir: Path) -> ModelBundle:
    """Verify and load models from ``model_dir``.

    Raises :class:`ModelLoadError` when anything is missing or does not match. A model
    file is only unpickled after its SHA-256 matched the manifest.
    """
    model_dir = Path(model_dir)
    manifest = read_manifest(model_dir)
    manifest_format = manifest.get("format")
    if (
        not isinstance(manifest_format, str)
        or manifest_format not in _ACCEPTED_MANIFEST_FORMATS
        or manifest.get("format_version") != MANIFEST_FORMAT_VERSION
    ):
        raise ModelLoadError("unknown manifest format")
    if manifest.get("feature_version") != FEATURE_VERSION:
        raise ModelLoadError(
            f"feature version mismatch (models {manifest.get('feature_version')!r}, "
            f"code {FEATURE_VERSION})"
        )
    if manifest.get("feature_names") != list(FEATURE_NAMES):
        raise ModelLoadError("feature layout mismatch")
    if manifest.get("sklearn_version") != sklearn.__version__:
        raise ModelLoadError(
            f"scikit-learn version mismatch (models {manifest.get('sklearn_version')!r}, "
            f"installed {sklearn.__version__})"
        )
    files = manifest.get("files")
    if not isinstance(files, dict):
        raise ModelLoadError("manifest has no file hashes")

    loaded: dict[str, object] = {}
    for name, expected_type in ((ANOMALY_FILE, AnomalyDetector),
                                (CLASSIFIER_FILE, AttackClassifier)):
        expected = files.get(name)
        if not isinstance(expected, str) or len(expected) != 64:
            raise ModelLoadError(f"manifest has no valid hash for {name}")
        data = _read_regular_file(model_dir / name, MAX_MODEL_BYTES)
        if not hmac.compare_digest(_sha256(data), expected.lower()):
            raise ModelLoadError(f"hash mismatch for {name}: file was modified or corrupted")
        try:
            obj = joblib.load(io.BytesIO(data))
        except Exception as exc:  # any unpickling failure means "unusable"
            raise ModelLoadError(f"cannot load {name}: {type(exc).__name__}") from exc
        if not isinstance(obj, expected_type) or not obj.fitted:
            raise ModelLoadError(f"{name} does not contain a fitted {expected_type.__name__}")
        loaded[name] = obj

    profile = manifest.get("benign_profile") or {}
    try:
        mean = np.asarray(profile["mean"], dtype=np.float64)
        std = np.asarray(profile["std"], dtype=np.float64)
    except (KeyError, TypeError, ValueError) as exc:
        raise ModelLoadError("manifest has no valid benign profile") from exc
    n = len(FEATURE_NAMES)
    if mean.shape != (n,) or std.shape != (n,) or not (
        np.all(np.isfinite(mean)) and np.all(np.isfinite(std))
    ):
        raise ModelLoadError("manifest has no valid benign profile")

    return ModelBundle(
        anomaly=loaded[ANOMALY_FILE],  # type: ignore[arg-type]
        classifier=loaded[CLASSIFIER_FILE],  # type: ignore[arg-type]
        benign_mean=mean,
        benign_std=std,
        manifest=manifest,
    )


# --------------------------------------------------------------------------------- the engine
class _SuspicionTracker:
    """Timestamps of recent suspicious events per principal and per source IP (bounded)."""

    def __init__(self, window_seconds: float, max_keys: int = MAX_TRACKED_SOURCES) -> None:
        self.window = float(window_seconds)
        self.max_keys = max_keys
        self._seen: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()

    @staticmethod
    def _keys(event: AccessEvent, *, for_record: bool = False) -> list[str]:
        keys = [f"ip:{event.source_ip}"]
        if event.principal == "anonymous":  # shared by every unauthenticated client
            return keys
        if for_record and event.action is Action.AUTH and not event.success:
            # A failed authentication only *claims* a key id. Counting it against that key
            # would let anyone who knows a key id (it is not secret) pre-load suspicion on
            # the legitimate holder; it counts against the source IP only.
            return keys
        keys.append(f"p:{event.principal}")
        return keys

    def prior(self, event: AccessEvent) -> int:
        now = event.timestamp.timestamp()
        with self._lock:
            best = 0
            for key in self._keys(event):
                times = self._seen.get(key)
                if times:
                    while times and times[0] < now - self.window:
                        times.popleft()
                    best = max(best, len(times))
            return best

    def record(self, event: AccessEvent) -> None:
        now = event.timestamp.timestamp()
        with self._lock:
            for key in self._keys(event, for_record=True):
                times = self._seen.get(key)
                if times is None:
                    if len(self._seen) >= self.max_keys:
                        self._seen.popitem(last=False)
                    times = self._seen[key] = deque(maxlen=64)
                else:
                    self._seen.move_to_end(key)
                times.append(now)

    def reset(self) -> None:
        with self._lock:
            self._seen.clear()


@dataclass(slots=True)
class _MlScores:
    p_attack: float
    anomaly: float
    anomaly_if: float
    anomaly_ae: float
    top_class: AttackType
    top_conf: float
    probs: dict[str, float]


_ML_FAILED = _MlScores(0.0, 0.0, 0.0, 0.0, AttackType.NORMAL, 0.0, {})  # sentinel


class DetectionEngine:
    """Hybrid detection engine. Thread-safe; one instance per gateway process."""

    def __init__(self, settings: Settings, rules: RuleEngine | None = None) -> None:
        if not 0 <= settings.alert_threshold <= settings.block_threshold <= 100:
            raise ValueError("thresholds must satisfy 0 <= alert <= block <= 100")
        self.settings = settings
        self.rules = rules or RuleEngine()
        # Location trust is earned only by requests the engine allowed without an alert.
        self._extractor = FeatureExtractor(window_seconds=settings.window_seconds,
                                           auto_trust=False)
        self._suspicion = _SuspicionTracker(settings.window_seconds)
        self._bundle: ModelBundle | None = None
        self._lock = threading.Lock()
        self._load_error: str | None = None

    # ------------------------------------------------------------------ model management
    @property
    def models_ready(self) -> bool:
        return self._bundle is not None

    @property
    def bundle(self) -> ModelBundle | None:
        """The active (verified) models, or None in rules-only mode."""
        return self._bundle

    def install_models(self, bundle: ModelBundle | None) -> None:
        """Swap the active models (``None`` = rules-only). Atomic for concurrent readers."""
        with self._lock:
            self._bundle = bundle

    def load_models(self, model_dir: Path | None = None) -> bool:
        """Load and verify models; returns False (and keeps rules-only) on any problem."""
        directory = Path(model_dir or self.settings.resolved_model_dir)
        try:
            bundle = load_bundle(directory)
        except ModelLoadError as exc:
            self._load_error = str(exc)
            logger.warning("models in %s not usable: %s", directory, exc)
            return False
        self._load_error = None
        self.install_models(bundle)
        logger.info("detection models loaded from %s (trained %s)", directory,
                    bundle.manifest.get("trained_at"))
        return True

    def bootstrap(self) -> None:
        """Load models; train them first if missing/incompatible and ``auto_train`` is on.

        Falls back to rules-only evaluation when no usable models can be obtained.
        """
        model_dir = self.settings.resolved_model_dir
        if self.load_models(model_dir):
            return
        if not self.settings.auto_train:
            logger.warning("auto_train disabled: running in rules-only mode")
            return
        logger.info("training detection models on simulated traffic (one-off)...")
        from .training import train_models  # local import: training imports this module

        try:
            train_models(self.settings, out_dir=model_dir)
        except Exception:
            logger.exception("model training failed: running in rules-only mode")
            return
        if not self.load_models(model_dir):
            logger.error("freshly trained models failed verification: rules-only mode")

    def model_info(self) -> dict[str, Any]:
        bundle = self._bundle
        info: dict[str, Any] = {
            "models_ready": bundle is not None,
            "mode": "hybrid" if bundle is not None else "rules-only",
            "feature_version": FEATURE_VERSION,
            "model_dir": str(self.settings.resolved_model_dir),
            "alert_threshold": self.settings.alert_threshold,
            "block_threshold": self.settings.block_threshold,
        }
        if bundle is None:
            info["trained_at"] = None
            info["metrics"] = {}
            if self._load_error:
                info["load_error"] = self._load_error
            return info
        m = bundle.manifest
        info.update(
            trained_at=m.get("trained_at"),
            sklearn_version=m.get("sklearn_version"),
            model_feature_version=m.get("feature_version"),
            classes=m.get("classes", []),
            metrics=m.get("metrics", {}),
        )
        return info

    def reset_state(self) -> None:
        """Forget all behavioural state (sliding windows, location history)."""
        self._extractor.reset()
        self._suspicion.reset()

    # ------------------------------------------------------------------ evaluation
    def evaluate(self, event: AccessEvent) -> Detection:
        """Observe ``event`` (updates behavioural state) and score it."""
        features, context = self._extractor.observe_with_context(event)
        hits = self.rules.evaluate(event, features, context)
        bundle = self._bundle
        if bundle is None:
            return self._finish(event, self._fuse(event, features, hits, None, None))
        try:
            ml: _MlScores | None = self._score_one(bundle, features)
        except Exception:
            logger.exception("ML scoring failed for event %s", event.event_id)
            ml = _ML_FAILED
        return self._finish(event, self._fuse(event, features, hits, ml, bundle))

    def _finish(self, event: AccessEvent, detection: Detection) -> Detection:
        """Verdict feedback: only requests allowed without an alert build location trust."""
        if detection.verdict is Verdict.ALLOW and event.success:
            self._extractor.confirm(event)
        return detection

    def evaluate_many(self, events: Iterable[AccessEvent]) -> list[Detection]:
        """Evaluate events in order; ML scoring is batched. Same results as ``evaluate``.

        Events are processed in chunks spanning less than ``BATCH_SPAN_SECONDS``; the
        verdict feedback of a chunk is applied before the next chunk is observed, which is
        early enough because location trust only counts verdicts older than
        ``TRUST_CONFIRM_LAG``.
        """
        events = list(events)
        out: list[Detection] = []
        start = 0
        while start < len(events):
            t0 = events[start].timestamp.timestamp()
            end = start + 1
            while end < len(events) and abs(events[end].timestamp.timestamp() - t0) < (
                BATCH_SPAN_SECONDS
            ):
                end += 1
            out.extend(self._evaluate_chunk(events[start:end]))
            start = end
        return out

    def _evaluate_chunk(self, events: list[AccessEvent]) -> list[Detection]:
        observed = [self._extractor.observe_with_context(ev) for ev in events]
        feats = [f for f, _ in observed]
        hits = [self.rules.evaluate(ev, f, ctx)
                for ev, (f, ctx) in zip(events, observed, strict=True)]
        bundle = self._bundle
        if bundle is None or not events:
            return [self._finish(ev, self._fuse(ev, f, h, None, None))
                    for ev, f, h in zip(events, feats, hits, strict=True)]
        try:
            scores = self._score_batch(bundle, np.vstack([to_vector(f) for f in feats]))
        except Exception:  # one bad row must not hide the rest: score individually
            logger.warning("batched ML scoring failed; scoring events one by one")
            scores = []
            for ev, f in zip(events, feats, strict=True):
                try:
                    scores.append(self._score_one(bundle, f))
                except Exception:
                    logger.exception("ML scoring failed for event %s", ev.event_id)
                    scores.append(_ML_FAILED)
        return [self._finish(ev, self._fuse(ev, f, h, s, bundle))
                for ev, f, h, s in zip(events, feats, hits, scores, strict=True)]

    # ------------------------------------------------------------------ internals
    @staticmethod
    def _score_batch(bundle: ModelBundle, X: np.ndarray) -> list[_MlScores]:
        proba = bundle.classifier.predict_proba(X)
        p_attack = bundle.classifier.p_attack(proba)
        anomaly, a_if, a_ae = bundle.anomaly.score_components(X)
        out = []
        for i in range(X.shape[0]):
            top, conf, probs = bundle.classifier.describe(proba[i])
            out.append(_MlScores(float(p_attack[i]), float(anomaly[i]), float(a_if[i]),
                                 float(a_ae[i]), top, conf, probs))
        return out

    @classmethod
    def _score_one(cls, bundle: ModelBundle, features: Mapping[str, float]) -> _MlScores:
        return cls._score_batch(bundle, to_vector(dict(features)).reshape(1, -1))[0]

    def _fuse(
        self,
        event: AccessEvent,
        features: dict[str, float],
        hits: list[RuleHit],
        ml: _MlScores | None,
        bundle: ModelBundle | None,
    ) -> Detection:
        s = self.settings
        top_hit = hits[0] if hits else None  # rules return most severe first
        rule_risk = RULE_RISK[top_hit.severity] if top_hit else 0.0

        reasons = [f"[{h.rule_id}] {h.description}" for h in hits]
        ml_failed = ml is _ML_FAILED
        if ml_failed:
            ml = None
        ml_risk = 0.0
        if ml is not None:
            ml_risk = 100.0 * (W_CLASSIFIER * ml.p_attack + W_ANOMALY * ml.anomaly)
            if ml.p_attack >= AGREEMENT_P_ATTACK and ml.anomaly >= AGREEMENT_ANOMALY:
                ml_risk += AGREEMENT_BOOST * min(ml.p_attack, ml.anomaly)
        risk = float(min(100.0, max(0.0, rule_risk, ml_risk)))
        if not math.isfinite(risk):  # fail closed on numerical trouble
            risk = 100.0
        if ml_failed:
            # Degraded, not silent: a human reviews what the models could not score.
            risk = max(risk, s.alert_threshold)

        deferred = ""
        escalated = ""
        if risk >= s.alert_threshold:
            prior = self._suspicion.prior(event)
            self._suspicion.record(event)
            if risk >= s.block_threshold and rule_risk < s.block_threshold:
                corroboration = prior + (1 if rule_risk >= RULE_RISK[Severity.MEDIUM] else 0)
                if corroboration < ML_BLOCK_MIN_PRIOR:
                    deferred = (
                        f"AI risk {risk:.0f} is above the block threshold, but blocking is "
                        f"deferred until the behaviour persists ({corroboration + 1}/"
                        f"{ML_BLOCK_MIN_PRIOR + 1} suspicious events)"
                    )
                    risk = max(s.alert_threshold, s.block_threshold - 0.5)
            elif (risk < s.block_threshold and ml is not None
                    and ml.p_attack >= ESCALATION_P_ATTACK
                    and prior >= ESCALATION_MIN_PRIOR
                    and (features.get("new_ip", 0.0) >= 1.0
                         or features.get("new_country", 0.0) >= 1.0)):
                escalated = (
                    f"Escalated: {prior + 1} suspicious events within {s.window_seconds} s "
                    "from a location this key has not earned trust for, and the AI "
                    f"classifier agrees ({ml.p_attack:.0%} attack probability)"
                )
                risk = float(s.block_threshold)

        if risk >= s.block_threshold:
            verdict = Verdict.BLOCK
        elif risk >= s.alert_threshold:
            verdict = Verdict.ALERT
        else:
            verdict = Verdict.ALLOW

        attack_type = AttackType.NORMAL
        if top_hit and SEVERITY_RANK[top_hit.severity] >= SEVERITY_RANK[Severity.HIGH]:
            attack_type = top_hit.attack_type
        elif verdict is not Verdict.ALLOW:
            if ml is not None and ml.top_class is not AttackType.NORMAL:
                attack_type = _consistent_attack(event.action, ml.top_class, ml.probs)
            elif top_hit and SEVERITY_RANK[top_hit.severity] >= SEVERITY_RANK[Severity.MEDIUM]:
                attack_type = top_hit.attack_type
            elif ml is not None:
                attack_type = _most_likely_attack(ml.probs) or AttackType.NORMAL
            elif top_hit:
                attack_type = top_hit.attack_type

        confidence = 0.0
        if ml is not None:
            confidence = ml.probs.get(attack_type.value, 0.0)
            reasons.append(
                f"AI classifier: {ml.top_class.value} ({ml.top_conf:.0%} confidence), "
                f"attack probability {ml.p_attack:.0%}"
            )
            reasons.append(
                f"Anomaly score {ml.anomaly:.2f} vs. benign baseline (isolation forest "
                f"{ml.anomaly_if:.2f}, autoencoder {ml.anomaly_ae:.2f})"
            )
            assert bundle is not None
            deviations = _top_deviations(features, bundle)
            if deviations:
                reasons.append("Most unusual features: " + "; ".join(deviations))
        elif ml_failed:
            reasons.append("ML scoring failed: evaluated with rules only, flagged for review")
        else:
            reasons.append("ML models not loaded: rules-only evaluation")
        if deferred:
            reasons.append(deferred)
        if escalated:
            reasons.append(escalated)
        reasons.append(f"Risk {risk:.0f}/100 -> {verdict.value}")

        return Detection(
            event_id=event.event_id,
            risk_score=round(risk, 2),
            verdict=verdict,
            attack_type=attack_type,
            attack_confidence=round(float(confidence), 4),
            anomaly_score=round(ml.anomaly, 4) if ml is not None else 0.0,
            rule_hits=hits,
            reasons=reasons,
            features=features,
        )


# Attack classes that can explain a request of the given action. A blocked DELETE is not
# "data exfiltration", whatever the classifier's top class says; the attribution decides
# the containment (e.g. bucket lockdown for destructive attacks).
_COMPATIBLE_ATTACKS: dict[Action, tuple[AttackType, ...]] = {
    Action.DELETE: (AttackType.MASS_DELETION, AttackType.RANSOMWARE),
    Action.WRITE: (AttackType.RANSOMWARE, AttackType.CREDENTIAL_MISUSE),
}


def _consistent_attack(
    action: Action, top: AttackType, probs: Mapping[str, float]
) -> AttackType:
    compatible = _COMPATIBLE_ATTACKS.get(action)
    if compatible is None or top in compatible:
        return top
    best = max(compatible, key=lambda a: probs.get(a.value, 0.0))
    return best if probs.get(best.value, 0.0) > 0.0 else top


def _most_likely_attack(probs: Mapping[str, float]) -> AttackType | None:
    attacks = {k: v for k, v in probs.items() if k != AttackType.NORMAL.value}
    if not attacks:
        return None
    return AttackType(max(attacks, key=attacks.__getitem__))


def _top_deviations(features: Mapping[str, float], bundle: ModelBundle) -> list[str]:
    x = to_vector(dict(features))
    std = np.maximum(bundle.benign_std, 1e-3)
    z = (x - bundle.benign_mean) / std
    order = np.argsort(-np.abs(z))[:TOP_DEVIATIONS]
    out = []
    for i in order:
        if abs(z[i]) < 2.0:
            break
        out.append(f"{FEATURE_NAMES[i]}={x[i]:.3g} (benign mean {bundle.benign_mean[i]:.3g}, "
                   f"z={z[i]:+.1f})")
    return out
