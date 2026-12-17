"""Explainable, high-precision detection rules.

Rules look at the behavioural features of one event (see :mod:`jyuneslymer.features`)
plus the event itself and return :class:`~jyuneslymer.models.RuleHit` objects. They are
the deterministic half of the hybrid engine: every hit carries a human-readable
explanation with the observed values, so an analyst can see *why* a request was blocked.

Rules are tuned for precision. They must stay silent on the simulator's hard negatives
(nightly backup reading thousands of objects, ETL jobs writing compressed parquet, media
teams uploading images, sync clients re-listing everything, people editing office files
in place) and leave the subtle cases to the machine-learning models.

The window features are ratios; :func:`window_counts` turns them back into absolute
counts per sliding window (``ratio * rate_window``), which is what most rules need.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass

import numpy as np

from ..features import FEATURE_INDEX
from ..models import AccessEvent, Action, AttackType, RuleHit, Severity

__all__ = [
    "DERIVED_NAMES",
    "SEVERITY_RANK",
    "RuleEngine",
    "RuleThresholds",
    "derive_matrix",
    "window_counts",
]

SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 0,
    Severity.MEDIUM: 1,
    Severity.HIGH: 2,
    Severity.CRITICAL: 3,
}

# Absolute per-window counts derived from the ratio features. They are appended
# (log1p-scaled) to the model input by :func:`derive_matrix`.
DERIVED_NAMES: tuple[str, ...] = (
    "reads_window",
    "writes_window",
    "deletes_window",
    "lists_window",
    "failures_window",
    "high_entropy_writes_window",
    "overwrites_window",
    "log_bytes_per_object_window",
)


def window_counts(f: Mapping[str, float]) -> dict[str, float]:
    """Absolute counts in the principal's sliding window, derived from a feature dict."""
    n = float(f.get("rate_window", 0.0))
    writes = f.get("write_ratio", 0.0) * n
    objects = f.get("distinct_objects_window", 0.0)
    return {
        "reads_window": round(f.get("read_ratio", 0.0) * n, 6),
        "writes_window": round(writes, 6),
        "deletes_window": round(f.get("delete_ratio", 0.0) * n, 6),
        "lists_window": round(f.get("list_ratio", 0.0) * n, 6),
        "failures_window": round(f.get("failure_ratio", 0.0) * n, 6),
        "high_entropy_writes_window": round(f.get("high_entropy_write_ratio", 0.0) * writes, 6),
        "overwrites_window": round(f.get("overwrite_ratio", 0.0) * writes, 6),
        "log_bytes_per_object_window": f.get("log_bytes_out_window", 0.0)
        - math.log1p(objects),
    }


def derive_matrix(X: np.ndarray) -> np.ndarray:
    """Vectorised :func:`window_counts` over a ``FEATURE_NAMES`` matrix (log1p-scaled counts).

    Returns an ``(n, len(DERIVED_NAMES))`` array. Pure function of ``X``.
    """
    X = np.asarray(X, dtype=np.float64)
    if X.ndim == 1:
        X = X.reshape(1, -1)

    def col(name: str) -> np.ndarray:
        return X[:, FEATURE_INDEX[name]]

    n = col("rate_window")
    writes = col("write_ratio") * n
    counts = np.column_stack(
        [
            col("read_ratio") * n,
            writes,
            col("delete_ratio") * n,
            col("list_ratio") * n,
            col("failure_ratio") * n,
            col("high_entropy_write_ratio") * writes,
            col("overwrite_ratio") * writes,
        ]
    )
    per_object = col("log_bytes_out_window") - np.log1p(col("distinct_objects_window"))
    return np.column_stack([np.log1p(np.maximum(counts, 0.0)), per_object])


@dataclass(frozen=True, slots=True)
class RuleThresholds:
    """Tunable thresholds. Defaults are tuned on simulated traffic (see ``training.py``).

    Counts refer to the feature extractor's sliding window (``window_seconds``).
    """

    # brute force / credential stuffing (failures per source IP)
    bf_ip_failures_medium: int = 4
    bf_ip_failures_high: int = 6
    bf_ip_failures_critical: int = 40
    stuffing_ip_principals: int = 5
    stuffing_ip_failures: int = 4
    post_bf_ip_failures: int = 6  # successful access from an IP that is brute forcing
    # mass deletion
    deletes_medium: int = 12
    deletes_medium_ratio: float = 0.6
    deletes_high: int = 20
    deletes_high_ratio: float = 0.5
    deletes_any_ratio_high: int = 40
    # Long-window budget (deletes in the last hour, any ratio): interleaving cheap reads
    # with deletes dilutes the window ratios above but not this absolute count.
    deletes_long_window_high: int = 40
    # ransomware (overwriting what was just read with ciphertext)
    ransom_overwrites_medium: int = 4
    ransom_overwrites_high: int = 6
    ransom_overwrite_ratio: float = 0.7
    ransom_high_entropy_ratio: float = 0.9
    ransom_mean_entropy: float = 7.85
    # Absolute-count path: robust when the victim's own earlier writes dilute the ratios.
    ransom_burst_overwrites: int = 10  # high-entropy overwrites in the window
    ransom_burst_overwrite_ratio: float = 0.4
    # exfiltration (bulk reads from a location that is new for the principal; the volume
    # and MEDIUM paths require a new *country*: services and people legitimately pick up
    # new IP addresses in their home country)
    exfil_new_location_reads_medium: int = 12
    exfil_new_location_reads_high: int = 40
    exfil_new_location_objects_high: int = 30
    exfil_new_location_log_bytes_high: float = 20.5  # log1p(bytes) ~ 800 MB ...
    exfil_new_location_log_bytes_min_reads: int = 15  # ... spread over at least this many reads
    exfil_min_log_bytes_per_object: float = 9.0  # ~8 KB per object: real downloads, not probes
    exfil_max_failure_ratio: float = 0.25  # failing reads are probing (enumeration)
    # enumeration
    enum_lists_high: int = 30
    enum_lists_ratio: float = 0.3
    enum_failures_high: int = 10
    enum_failure_ratio: float = 0.25
    enum_ip_failures: int = 5
    enum_new_location_lists_medium: int = 10
    enum_new_ip_failure_ratio: float = 0.1
    # credential misuse
    misuse_requires_off_hours: bool = True


_FAMILY = {
    AttackType.BRUTE_FORCE: "access",
    AttackType.CREDENTIAL_MISUSE: "access",
    AttackType.ENUMERATION: "recon",
    AttackType.DATA_EXFILTRATION: "theft",
    AttackType.RANSOMWARE: "destruction",
    AttackType.MASS_DELETION: "destruction",
}


def _hit(rule_id: str, severity: Severity, attack: AttackType, description: str) -> RuleHit:
    return RuleHit(rule_id=rule_id, description=description, severity=severity,
                   attack_type=attack)


def _n(value: float) -> str:
    """Compact rendering of a count for explanations."""
    return str(round(value))


class RuleEngine:
    """Evaluates the rule set. Stateless and thread-safe (all state lives in features)."""

    def __init__(self, thresholds: RuleThresholds | None = None) -> None:
        self.thresholds = thresholds or RuleThresholds()

    def evaluate(
        self,
        event: AccessEvent,
        features: Mapping[str, float],
        context: Mapping[str, float] | None = None,
    ) -> list[RuleHit]:
        """Return the rules that fire for ``event``, most severe first.

        ``context`` carries long-horizon counters from
        :meth:`~jyuneslymer.features.FeatureExtractor.observe_with_context` (rules that
        need them are skipped without it).
        """
        t = self.thresholds
        f = features
        ctx = context or {}
        c = window_counts(f)
        hits: list[RuleHit] = []

        is_auth = event.action is Action.AUTH
        ip_fail = f.get("ip_failures_window", 0.0)
        ip_principals = f.get("ip_distinct_principals", 0.0)
        new_ip = f.get("new_ip", 0.0) >= 1.0
        new_country = f.get("new_country", 0.0) >= 1.0
        new_location = new_ip or new_country
        where = "a new country" if new_country else "a new IP address"

        # ---- brute force & credential stuffing -------------------------------------------
        if is_auth and not event.success:
            if ip_fail >= t.bf_ip_failures_critical:
                hits.append(_hit("BF-002", Severity.CRITICAL, AttackType.BRUTE_FORCE,
                                 f"Sustained brute force: {_n(ip_fail)} failed requests from "
                                 f"{event.source_ip} in the window"))
            elif ip_fail >= t.bf_ip_failures_high:
                hits.append(_hit("BF-001", Severity.HIGH, AttackType.BRUTE_FORCE,
                                 f"Brute force: {_n(ip_fail)} failed requests from "
                                 f"{event.source_ip} in the window"))
            elif ip_fail >= t.bf_ip_failures_medium:
                hits.append(_hit("BF-000", Severity.MEDIUM, AttackType.BRUTE_FORCE,
                                 f"Repeated authentication failures: {_n(ip_fail)} from "
                                 f"{event.source_ip} in the window"))
            if (ip_principals >= t.stuffing_ip_principals
                    and ip_fail >= t.stuffing_ip_failures):
                hits.append(_hit("BF-003", Severity.HIGH, AttackType.BRUTE_FORCE,
                                 f"Credential stuffing: {_n(ip_principals)} different keys "
                                 f"tried from {event.source_ip} with {_n(ip_fail)} failures"))
        elif (event.success and ip_fail >= t.post_bf_ip_failures
                and c["failures_window"] * 2 < ip_fail):
            # The IP's failures came from *other* keys (guessing), not from this principal's
            # own requests (which would be probing / enumeration instead).
            hits.append(_hit("BF-004", Severity.CRITICAL, AttackType.BRUTE_FORCE,
                             f"Successful access from {event.source_ip} right after "
                             f"{_n(ip_fail)} failed attempts from the same IP "
                             "(likely compromised credential)"))

        # ---- mass deletion ----------------------------------------------------------------
        deletes = c["deletes_window"]
        delete_ratio = f.get("delete_ratio", 0.0)
        if deletes >= t.deletes_any_ratio_high or (
            deletes >= t.deletes_high and delete_ratio >= t.deletes_high_ratio
        ):
            hits.append(_hit("DEL-002", Severity.HIGH, AttackType.MASS_DELETION,
                             f"Mass deletion: {_n(deletes)} objects deleted in the window "
                             f"({delete_ratio:.0%} of requests)"))
        elif (event.action is Action.DELETE
                and ctx.get("deletes_long_window", 0.0) >= t.deletes_long_window_high):
            long_deletes = ctx["deletes_long_window"]
            hits.append(_hit("DEL-003", Severity.HIGH, AttackType.MASS_DELETION,
                             f"Sustained deletion: {_n(long_deletes)} objects deleted in the "
                             "last hour"))
        elif deletes >= t.deletes_medium and delete_ratio >= t.deletes_medium_ratio:
            hits.append(_hit("DEL-001", Severity.MEDIUM, AttackType.MASS_DELETION,
                             f"Unusual deletion burst: {_n(deletes)} deletes in the window "
                             f"({delete_ratio:.0%} of requests)"))

        # ---- ransomware -------------------------------------------------------------------
        overwrites = c["overwrites_window"]
        mean_entropy = f.get("mean_write_entropy", 0.0)
        ransom_shape = (
            f.get("overwrite_ratio", 0.0) >= t.ransom_overwrite_ratio
            and f.get("high_entropy_write_ratio", 0.0) >= t.ransom_high_entropy_ratio
            and mean_entropy >= t.ransom_mean_entropy
        )
        he_overwrites = min(overwrites, c["high_entropy_writes_window"])
        ransom_burst = (
            he_overwrites >= t.ransom_burst_overwrites
            and f.get("overwrite_ratio", 0.0) >= t.ransom_burst_overwrite_ratio
        )
        if ransom_burst or (ransom_shape and overwrites >= t.ransom_overwrites_high):
            hits.append(_hit("RAN-002", Severity.HIGH, AttackType.RANSOMWARE,
                             f"Ransomware pattern: {_n(overwrites)} objects read and "
                             f"overwritten with high-entropy data (mean {mean_entropy:.2f} "
                             "bits/byte) in the window"))
        elif ransom_shape and overwrites >= t.ransom_overwrites_medium:
            hits.append(_hit("RAN-001", Severity.MEDIUM, AttackType.RANSOMWARE,
                             f"Possible encryption in place: {_n(overwrites)} objects "
                             f"overwritten with high-entropy data ({mean_entropy:.2f} "
                             "bits/byte)"))

        # ---- exfiltration -----------------------------------------------------------------
        reads = c["reads_window"]
        objects = f.get("distinct_objects_window", 0.0)
        log_out = f.get("log_bytes_out_window", 0.0)
        downloading = (
            c["log_bytes_per_object_window"] >= t.exfil_min_log_bytes_per_object
            and f.get("failure_ratio", 0.0) < t.exfil_max_failure_ratio
        )
        if new_location and downloading:
            if (reads >= t.exfil_new_location_reads_high
                    and objects >= t.exfil_new_location_objects_high) or (
                    new_country and log_out >= t.exfil_new_location_log_bytes_high
                    and reads >= t.exfil_new_location_log_bytes_min_reads):
                hits.append(_hit("EXF-002", Severity.HIGH, AttackType.DATA_EXFILTRATION,
                                 f"Bulk download from {where}: {_n(reads)} reads of "
                                 f"{_n(objects)} objects, {math.expm1(log_out) / 1e6:.0f} MB "
                                 "in the window"))
            elif new_country and reads >= t.exfil_new_location_reads_medium:
                hits.append(_hit("EXF-001", Severity.MEDIUM, AttackType.DATA_EXFILTRATION,
                                 f"Elevated downloads from {where}: {_n(reads)} reads in the "
                                 "window"))

        # ---- enumeration ------------------------------------------------------------------
        lists = c["lists_window"]
        failures = c["failures_window"]
        list_ratio = f.get("list_ratio", 0.0)
        failure_ratio = f.get("failure_ratio", 0.0)
        if not is_auth:
            # A new IP alone is weak evidence (office NAT pools, ISP changes stay "new"
            # until trusted): it needs some failing requests, as in ENU-001.
            if lists >= t.enum_lists_high and list_ratio >= t.enum_lists_ratio and (
                    new_country or failure_ratio >= t.enum_failure_ratio
                    or (new_ip and failure_ratio >= t.enum_new_ip_failure_ratio)):
                hits.append(_hit("ENU-002", Severity.HIGH, AttackType.ENUMERATION,
                                 f"Namespace enumeration: {_n(lists)} listings in the window "
                                 f"({failure_ratio:.0%} failing)"))
            elif (failures >= t.enum_failures_high and failure_ratio >= t.enum_failure_ratio
                    and ip_fail >= t.enum_ip_failures):
                hits.append(_hit("ENU-003", Severity.HIGH, AttackType.ENUMERATION,
                                 f"Probing for objects: {_n(failures)} failed requests in the "
                                 f"window ({failure_ratio:.0%} of requests)"))
            elif lists >= t.enum_new_location_lists_medium and (
                    new_country or (new_ip and failure_ratio >= t.enum_new_ip_failure_ratio)):
                hits.append(_hit("ENU-001", Severity.MEDIUM, AttackType.ENUMERATION,
                                 f"Listing activity from {where}: {_n(lists)} listings in the "
                                 "window"))

        # ---- credential misuse ------------------------------------------------------------
        off_hours = f.get("off_hours", 0.0) >= 1.0
        if new_country and event.success and (off_hours or not t.misuse_requires_off_hours):
            hits.append(_hit("CRM-001", Severity.MEDIUM, AttackType.CREDENTIAL_MISUSE,
                             "Valid key used from a country it never used before, outside "
                             "working hours"))
        elif new_ip and event.success and not hits:
            hits.append(_hit("CRM-000", Severity.LOW, AttackType.CREDENTIAL_MISUSE,
                             f"Key used from {where}"))

        # ---- correlation: several independent signals at once ------------------------------
        strong = [h for h in hits if SEVERITY_RANK[h.severity] >= SEVERITY_RANK[Severity.HIGH]]
        families = {_FAMILY.get(h.attack_type, "other") for h in hits
                    if SEVERITY_RANK[h.severity] >= SEVERITY_RANK[Severity.MEDIUM]}
        destructive = [h for h in strong if _FAMILY.get(h.attack_type) == "destruction"]
        if strong and not any(h.severity is Severity.CRITICAL for h in hits) and (
                len(families) >= 2 or (destructive and new_location)):
            lead = (destructive or strong)[0]
            signals = sorted({h.rule_id for h in hits if h.severity is not Severity.LOW})
            context = f" from {where}" if new_location else ""
            hits.append(_hit("COR-001", Severity.CRITICAL, lead.attack_type,
                             f"Multiple independent attack signals coincide{context}: "
                             f"{', '.join(signals)}"))

        hits.sort(key=lambda h: SEVERITY_RANK[h.severity], reverse=True)
        return hits
