"""Supervised attack classifier.

A :class:`~sklearn.ensemble.HistGradientBoostingClassifier` trained on labelled
(simulated) traffic predicts which :class:`~jyuneslymer.models.AttackType` an event
belongs to. Gradient-boosted trees handle the mix of counts, ratios and binary flags
without scaling and capture interactions such as "new country *and* off hours *and*
reads", which single rules cannot express without exploding in number.

Benign traffic outnumbers each attack class by far, so rows are weighted to soften the
imbalance: ``weight(class) = (n_normal / n_class) ** balance_power``. A power of 1
would fully balance the classes; slightly less keeps the benign class dominant enough
to protect the false-positive rate.

*Hard negatives* get extra weight: benign rows in rare contexts (an authentication failure,
a new country, a new IP address) are exactly where "rare" and "malicious" are easiest to
confuse. Up-weighting them teaches the classifier to recognise attack *behaviour* rather
than mere rarity, which is the anomaly detector's job. Without it a traveller's first hour
abroad or a single mistyped key looks like an attack to the classifier.

Persistence uses joblib (pickle): only load model files from a trusted location.
"""

from __future__ import annotations

import logging
from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from typing import Self

import joblib
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier

from ..features import FEATURE_INDEX
from ..models import AttackType
from .anomaly import model_input

__all__ = ["AttackClassifier"]

logger = logging.getLogger(__name__)


class AttackClassifier:
    """Multi-class attack classifier over behavioural features."""

    def __init__(
        self,
        max_iter: int = 250,
        learning_rate: float = 0.1,
        max_leaf_nodes: int = 31,
        min_samples_leaf: int = 40,
        l2_regularization: float = 1.0,
        balance_power: float = 0.75,
        hard_negative_weight: float = 8.0,
        new_ip_negative_weight: float = 2.0,
        random_state: int = 7,
    ) -> None:
        self.max_iter = max_iter
        self.learning_rate = learning_rate
        self.max_leaf_nodes = max_leaf_nodes
        self.min_samples_leaf = min_samples_leaf
        self.l2_regularization = l2_regularization
        self.balance_power = balance_power
        self.hard_negative_weight = hard_negative_weight
        self.new_ip_negative_weight = new_ip_negative_weight
        self.random_state = random_state
        self.model_: HistGradientBoostingClassifier | None = None
        self.classes_: list[AttackType] = []
        self.class_counts_: dict[str, int] = {}
        self._normal_index: int | None = None

    @property
    def fitted(self) -> bool:
        return self.model_ is not None

    @property
    def normal_index(self) -> int | None:
        """Column of ``AttackType.NORMAL`` in :meth:`predict_proba` output (None if absent)."""
        return self._normal_index

    def fit(self, X: np.ndarray, y: Sequence[AttackType | str]) -> Self:
        """Fit on a ``FEATURE_NAMES`` matrix and one label per row."""
        Z = model_input(X)
        labels = np.array([AttackType(v).value for v in y])
        if labels.shape[0] != Z.shape[0]:
            raise ValueError("X and y have different lengths")
        counts = Counter(labels.tolist())
        if len(counts) < 2:
            raise ValueError("need at least two classes to train the classifier")
        n_ref = counts.get(AttackType.NORMAL.value, max(counts.values()))
        class_weight = {c: (n_ref / n) ** self.balance_power for c, n in counts.items()}
        weights = np.array([class_weight[c] for c in labels])
        weights *= self._hard_negative_factor(np.asarray(X, dtype=np.float64), labels)

        self.model_ = HistGradientBoostingClassifier(
            max_iter=self.max_iter,
            learning_rate=self.learning_rate,
            max_leaf_nodes=self.max_leaf_nodes,
            min_samples_leaf=self.min_samples_leaf,
            l2_regularization=self.l2_regularization,
            early_stopping=False,
            random_state=self.random_state,
        )
        self.model_.fit(Z, labels, sample_weight=weights)
        self.classes_ = [AttackType(c) for c in self.model_.classes_]
        self.class_counts_ = dict(sorted(counts.items()))
        self._normal_index = (
            self.classes_.index(AttackType.NORMAL) if AttackType.NORMAL in self.classes_
            else None
        )
        logger.info("attack classifier fitted on %d rows: %s", Z.shape[0], self.class_counts_)
        return self

    def _hard_negative_factor(self, X: np.ndarray, labels: np.ndarray) -> np.ndarray:
        benign = labels == AttackType.NORMAL.value
        rare = (X[:, FEATURE_INDEX["is_auth"]] >= 1) | (X[:, FEATURE_INDEX["new_country"]] >= 1)
        new_ip = X[:, FEATURE_INDEX["new_ip"]] >= 1
        factor = np.ones(X.shape[0])
        factor[benign & new_ip] = self.new_ip_negative_weight
        factor[benign & rare] = self.hard_negative_weight
        return factor

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        """Class probabilities, columns ordered as :attr:`classes_`."""
        if self.model_ is None:
            raise RuntimeError("classifier is not fitted")
        return self.model_.predict_proba(model_input(X))

    def p_attack(self, proba: np.ndarray) -> np.ndarray:
        """Probability that each row is *any* attack (``1 - P(normal)``)."""
        if self._normal_index is None:
            return np.ones(proba.shape[0])
        return np.clip(1.0 - proba[:, self._normal_index], 0.0, 1.0)

    def describe(self, proba_row: np.ndarray) -> tuple[AttackType, float, dict[str, float]]:
        """Top class, its probability and the full ``{attack_type: probability}`` dict."""
        probs = {c.value: float(p) for c, p in zip(self.classes_, proba_row, strict=True)}
        best = int(np.argmax(proba_row))
        return self.classes_[best], float(proba_row[best]), probs

    def predict(self, x_row: np.ndarray) -> tuple[AttackType, float, dict[str, float]]:
        """Predict one row: ``(attack_type, confidence, probabilities)``."""
        row = np.asarray(x_row, dtype=np.float64).reshape(1, -1)
        return self.describe(self.predict_proba(row)[0])

    # ------------------------------------------------------------------ persistence
    def save(self, path: Path) -> None:
        if not self.fitted:
            raise RuntimeError("refusing to save an unfitted classifier")
        joblib.dump(self, Path(path), compress=3)

    @classmethod
    def load(cls, path: Path) -> AttackClassifier:
        """Load a classifier saved with :meth:`save`.

        joblib uses pickle: **only load files from a trusted location**. The detection
        engine verifies the file's SHA-256 against its manifest before calling this.
        """
        obj = joblib.load(Path(path))
        if not isinstance(obj, cls) or not obj.fitted:
            raise TypeError("file does not contain a fitted AttackClassifier")
        return obj
