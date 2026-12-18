"""Unsupervised anomaly detection: IsolationForest + autoencoder, calibrated on benign traffic.

The detector learns what *normal* behaviour looks like and scores how far an event's
behavioural features are from it, without needing attack examples. That makes it the
part of the engine that can flag attacks no rule and no labelled example anticipated.

Pipeline (all fitted on benign rows only):

1. ``FEATURE_NAMES`` vector + derived window counts (:func:`.rules.derive_matrix`).
2. Standardisation (mean / std of benign data), clipped to ``±CLIP_Z`` so one extreme
   feature cannot dominate and scores stay finite.
3. Two complementary detectors:

   * **IsolationForest** - isolates rare points with few random splits; good at
     points that are extreme along a few axes.
   * **Autoencoder** - an ``MLPRegressor`` with a narrow bottleneck trained to
     reconstruct benign vectors; its reconstruction error is high for combinations
     of feature values that never co-occur in benign traffic, even if each value
     on its own is common.

4. **Calibration** on a held-out benign split: each raw score is mapped to ``[0, 1]``
   by a piecewise function. Up to the benign 99.5th percentile it is the empirical
   CDF scaled to ``[0, 0.6]``; beyond it the score rises smoothly towards 1 as
   ``0.6 + 0.4 * (1 - exp(-(raw - q99.5) / tail))`` where ``tail`` is the benign
   ``q99.5 - q50`` spread. So 0.6 means "as unusual as the most unusual 0.5 % of
   benign events" and values near 1 are far outside anything seen in benign traffic.

5. **Combination**: ``score = 0.75 * max(a_if, a_ae) + 0.25 * min(a_if, a_ae)``
   (equivalently ``0.5 * max + 0.5 * mean``). The max lets either detector raise
   the alarm; the mean term rewards agreement, so a single detector's tail noise does
   not saturate the score.

Persistence uses joblib, which is pickle based: only load model files from a trusted
location that is writable by the service alone. The detection engine additionally
verifies SHA-256 hashes from a manifest before loading anything.
"""

from __future__ import annotations

import logging
import math
import warnings
from pathlib import Path
from typing import Self

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.exceptions import ConvergenceWarning
from sklearn.neural_network import MLPRegressor

from ..features import FEATURE_NAMES
from .rules import derive_matrix

__all__ = ["CLIP_Z", "AnomalyDetector", "QuantileCalibrator", "model_input"]

logger = logging.getLogger(__name__)

CLIP_Z = 8.0
_N_BASE = len(FEATURE_NAMES)


def model_input(X: np.ndarray) -> np.ndarray:
    """Model input matrix: the ``FEATURE_NAMES`` columns followed by derived window counts."""
    X = np.asarray(X, dtype=np.float64)
    if X.ndim == 1:
        X = X.reshape(1, -1)
    if X.shape[1] != _N_BASE:
        raise ValueError(f"expected {_N_BASE} feature columns, got {X.shape[1]}")
    if not np.all(np.isfinite(X)):
        raise ValueError("feature matrix contains NaN or infinite values")
    return np.hstack([X, derive_matrix(X)])


class QuantileCalibrator:
    """Maps raw anomaly scores to ``[0, 1]`` using a benign reference distribution."""

    KNEE_QUANTILE = 0.995
    KNEE_SCORE = 0.6

    def __init__(self, n_quantiles: int = 256) -> None:
        self.n_quantiles = n_quantiles
        self.grid_: np.ndarray | None = None
        self.values_: np.ndarray | None = None
        self.knee_: float = 0.0
        self.tail_: float = 1.0

    def fit(self, raw: np.ndarray) -> Self:
        raw = np.asarray(raw, dtype=np.float64).ravel()
        if raw.size < 10:
            raise ValueError("need at least 10 benign scores to calibrate")
        self.grid_ = np.linspace(0.0, self.KNEE_QUANTILE, self.n_quantiles)
        self.values_ = np.maximum.accumulate(np.quantile(raw, self.grid_))
        self.knee_ = float(self.values_[-1])
        spread = self.knee_ - float(np.quantile(raw, 0.5))
        scale = float(np.std(raw)) or 1.0
        self.tail_ = max(spread, 1e-3 * scale, 1e-12)
        return self

    def transform(self, raw: np.ndarray) -> np.ndarray:
        if self.grid_ is None or self.values_ is None:
            raise RuntimeError("calibrator is not fitted")
        raw = np.asarray(raw, dtype=np.float64)
        below = np.interp(raw, self.values_, self.grid_) / self.KNEE_QUANTILE * self.KNEE_SCORE
        excess = np.maximum(raw - self.knee_, 0.0) / self.tail_
        above = self.KNEE_SCORE + (1.0 - self.KNEE_SCORE) * (1.0 - np.exp(-excess))
        return np.clip(np.where(raw > self.knee_, above, below), 0.0, 1.0)


def _average_path_length(n: np.ndarray) -> np.ndarray:
    """Expected path length of an unsuccessful BST search (Liu et al., IsolationForest)."""
    n = np.asarray(n, dtype=np.float64)
    out = np.zeros_like(n)
    two = n == 2
    big = n > 2
    out[two] = 1.0
    nb = n[big]
    out[big] = 2.0 * (np.log(nb - 1.0) + np.euler_gamma) - 2.0 * (nb - 1.0) / nb
    return out


class _CompiledForest:
    """Numpy re-implementation of ``IsolationForest.score_samples`` for low latency.

    sklearn walks every tree in a Python loop, which costs milliseconds for a single
    row. Here all trees are packed into padded arrays and traversed together. The
    result equals ``-forest.score_samples(X)`` (verified in the tests).
    """

    def __init__(self, forest: IsolationForest) -> None:
        trees = [est.tree_ for est in forest.estimators_]
        features_per_tree = forest.estimators_features_
        width = max(t.node_count for t in trees)
        n = len(trees)
        self.left = np.zeros((n, width), dtype=np.intp)
        self.right = np.zeros((n, width), dtype=np.intp)
        self.feature = np.zeros((n, width), dtype=np.intp)
        self.threshold = np.zeros((n, width), dtype=np.float64)
        self.leaf_value = np.zeros((n, width), dtype=np.float64)
        depth_max = 0
        for i, (tree, feats) in enumerate(zip(trees, features_per_tree, strict=True)):
            m = tree.node_count
            left = tree.children_left.astype(np.intp)
            right = tree.children_right.astype(np.intp)
            is_leaf = left == -1
            idx = np.arange(m)
            left = np.where(is_leaf, idx, left)
            right = np.where(is_leaf, idx, right)
            depth = np.zeros(m, dtype=np.float64)
            for node in range(m):  # nodes are stored parent-before-child
                if not is_leaf[node]:
                    depth[left[node]] = depth[node] + 1
                    depth[right[node]] = depth[node] + 1
            depth_max = max(depth_max, int(depth.max()))
            feat = np.where(is_leaf, 0, tree.feature).astype(np.intp)
            self.left[i, :m] = left
            self.right[i, :m] = right
            self.feature[i, :m] = np.asarray(feats, dtype=np.intp)[feat]
            self.threshold[i, :m] = tree.threshold
            self.leaf_value[i, :m] = np.where(
                is_leaf, depth + _average_path_length(tree.n_node_samples), 0.0
            )
        self.depth = depth_max
        self.rows = np.arange(n)
        self.denominator = n * float(_average_path_length(np.array([forest.max_samples_]))[0])

    def score(self, x: np.ndarray) -> float:
        """Anomaly score in (0, 1) of one row; higher means more anomalous."""
        x = x.astype(np.float32).astype(np.float64)  # sklearn trees compare in float32
        nodes = np.zeros(len(self.rows), dtype=np.intp)
        for _ in range(self.depth):
            go_left = x[self.feature[self.rows, nodes]] <= self.threshold[self.rows, nodes]
            nodes = np.where(go_left, self.left[self.rows, nodes], self.right[self.rows, nodes])
        total = float(self.leaf_value[self.rows, nodes].sum())
        return math.pow(2.0, -total / self.denominator)


class AnomalyDetector:
    """IsolationForest + autoencoder ensemble with benign-calibrated ``[0, 1]`` scores."""

    def __init__(
        self,
        n_estimators: int = 100,
        max_samples: int = 256,
        hidden_layers: tuple[int, ...] = (32, 8, 32),
        ae_max_iter: int = 80,
        calibration_fraction: float = 0.2,
        random_state: int = 7,
    ) -> None:
        if not 0.05 <= calibration_fraction <= 0.5:
            raise ValueError("calibration_fraction must be in [0.05, 0.5]")
        self.n_estimators = n_estimators
        self.max_samples = max_samples
        self.hidden_layers = hidden_layers
        self.ae_max_iter = ae_max_iter
        self.calibration_fraction = calibration_fraction
        self.random_state = random_state
        self.mean_: np.ndarray | None = None
        self.scale_: np.ndarray | None = None
        self.forest_: IsolationForest | None = None
        self.autoencoder_: MLPRegressor | None = None
        self.if_calibrator_ = QuantileCalibrator()
        self.ae_calibrator_ = QuantileCalibrator()
        self.n_train_: int = 0
        self._compiled: _CompiledForest | None = None

    # ------------------------------------------------------------------ fitting
    @property
    def fitted(self) -> bool:
        return self.forest_ is not None and self.autoencoder_ is not None

    def fit(self, X_benign: np.ndarray) -> Self:
        """Fit on benign rows (``FEATURE_NAMES`` layout) and calibrate on a held-out split."""
        Z_all = model_input(X_benign)
        n = Z_all.shape[0]
        if n < 200:
            raise ValueError("need at least 200 benign rows to fit the anomaly detector")
        rng = np.random.default_rng(self.random_state)
        order = rng.permutation(n)
        n_cal = max(50, int(n * self.calibration_fraction))
        cal_idx, fit_idx = order[:n_cal], order[n_cal:]
        Z_fit = Z_all[fit_idx]

        self.mean_ = Z_fit.mean(axis=0)
        std = Z_fit.std(axis=0)
        # Near-constant features get a floor: rare deviations still stand out (and are then
        # bounded by the clipping) without dividing by zero.
        self.scale_ = np.maximum(std, 1e-3)
        S_fit = self._standardize(Z_fit)

        self.forest_ = IsolationForest(
            n_estimators=self.n_estimators,
            max_samples=min(self.max_samples, S_fit.shape[0]),
            random_state=self.random_state,
            n_jobs=1,
        ).fit(S_fit)
        self._compiled = _CompiledForest(self.forest_)

        self.autoencoder_ = MLPRegressor(
            hidden_layer_sizes=self.hidden_layers,
            activation="relu",
            alpha=1e-4,
            batch_size=256,
            learning_rate_init=2e-3,
            max_iter=self.ae_max_iter,
            early_stopping=True,
            validation_fraction=0.1,
            n_iter_no_change=6,
            random_state=self.random_state,
        )
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", ConvergenceWarning)
            self.autoencoder_.fit(S_fit, S_fit)

        S_cal = self._standardize(Z_all[cal_idx])
        self.if_calibrator_.fit(self._raw_if(S_cal))
        self.ae_calibrator_.fit(self._raw_ae(S_cal))
        self.n_train_ = int(Z_fit.shape[0])
        logger.info("anomaly detector fitted on %d benign rows (%d for calibration)",
                    Z_fit.shape[0], n_cal)
        return self

    # ------------------------------------------------------------------ scoring
    def _standardize(self, Z: np.ndarray) -> np.ndarray:
        assert self.mean_ is not None and self.scale_ is not None
        return np.clip((Z - self.mean_) / self.scale_, -CLIP_Z, CLIP_Z)

    def _raw_if(self, S: np.ndarray) -> np.ndarray:
        assert self.forest_ is not None
        return -self.forest_.score_samples(S)

    def _raw_ae(self, S: np.ndarray) -> np.ndarray:
        recon = self._ae_forward(S)
        return np.mean((recon - S) ** 2, axis=1)

    def _ae_forward(self, S: np.ndarray) -> np.ndarray:
        """Plain numpy forward pass of the autoencoder (same result as ``predict``)."""
        assert self.autoencoder_ is not None
        h = S
        layers = list(zip(self.autoencoder_.coefs_, self.autoencoder_.intercepts_, strict=True))
        for i, (w, b) in enumerate(layers):
            h = h @ w + b
            if i < len(layers) - 1:
                np.maximum(h, 0.0, out=h)
        return h

    def _combine(self, a_if: np.ndarray, a_ae: np.ndarray) -> np.ndarray:
        hi = np.maximum(a_if, a_ae)
        lo = np.minimum(a_if, a_ae)
        return np.clip(0.75 * hi + 0.25 * lo, 0.0, 1.0)

    def score_components(self, X: np.ndarray) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
        """Return ``(combined, isolation_forest, autoencoder)`` calibrated scores."""
        if not self.fitted:
            raise RuntimeError("anomaly detector is not fitted")
        S = self._standardize(model_input(X))
        if S.shape[0] == 1:
            if self._compiled is None:
                self._compiled = _CompiledForest(self.forest_)  # type: ignore[arg-type]
            raw_if = np.array([self._compiled.score(S[0])])
        else:
            raw_if = self._raw_if(S)
        a_if = self.if_calibrator_.transform(raw_if)
        a_ae = self.ae_calibrator_.transform(self._raw_ae(S))
        return self._combine(a_if, a_ae), a_if, a_ae

    def score(self, X: np.ndarray) -> np.ndarray:
        """Calibrated anomaly score in ``[0, 1]`` for each row of ``X``."""
        return self.score_components(X)[0]

    # ------------------------------------------------------------------ persistence
    def __getstate__(self) -> dict[str, object]:
        state = self.__dict__.copy()
        state["_compiled"] = None  # rebuilt lazily; keeps the file small
        return state

    def __setstate__(self, state: dict[str, object]) -> None:
        self.__dict__.update(state)
        if self.forest_ is not None:
            self._compiled = _CompiledForest(self.forest_)

    def save(self, path: Path) -> None:
        if not self.fitted:
            raise RuntimeError("refusing to save an unfitted anomaly detector")
        joblib.dump(self, Path(path), compress=3)

    @classmethod
    def load(cls, path: Path) -> AnomalyDetector:
        """Load a detector saved with :meth:`save`.

        joblib uses pickle: **only load files from a trusted location**. The detection
        engine verifies the file's SHA-256 against its manifest before calling this.
        """
        obj = joblib.load(Path(path))
        if not isinstance(obj, cls) or not obj.fitted:
            raise TypeError("file does not contain a fitted AnomalyDetector")
        return obj
