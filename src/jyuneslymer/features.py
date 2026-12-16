"""Behavioural feature extraction.

Every access event is turned into a fixed-length numeric vector that describes
*the behaviour around it*: how fast the principal is going, how much data is
leaving, what mix of operations it performs, whether its location is new, how
random the data it writes looks, and how many failures its source IP produced.

The extractor is stateful (sliding windows per principal and per source IP)
and must see events in roughly chronological order. The same code is used for
training (over simulated traffic) and for live inference in the gateway, so
training and serving cannot drift apart.

``FEATURE_NAMES`` defines the vector layout. Changing it invalidates trained
models; bump ``FEATURE_VERSION`` when you do.
"""

from __future__ import annotations

import math
import threading
from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime

import numpy as np

from .models import AccessEvent, Action, AttackType

FEATURE_VERSION = 2

FEATURE_NAMES: tuple[str, ...] = (
    "rate_1m",  # principal events in the last 60 s (including this one)
    "rate_window",  # principal events in the sliding window
    "log_bytes_out_window",  # log1p(bytes read in window)
    "log_bytes_in_window",  # log1p(bytes written in window)
    "distinct_objects_window",  # distinct object keys touched in window
    "read_ratio",
    "write_ratio",
    "delete_ratio",
    "list_ratio",
    "failure_ratio",  # failed events / events, principal, window
    "ip_failures_window",  # failed events from this source IP (any principal)
    "ip_distinct_principals",  # distinct principals seen from this IP in window
    "mean_write_entropy",  # mean payload entropy of writes in window (bits/byte)
    "high_entropy_write_ratio",  # writes with entropy >= HIGH_ENTROPY / writes
    "overwrite_ratio",  # writes to keys this principal read in the window / writes
    "hour_sin",
    "hour_cos",
    "off_hours",  # 1 if 22:00-06:00 UTC
    "new_ip",  # 1 while this IP is new for an established principal (see NOVELTY_SECONDS)
    "new_country",  # 1 while this country is new for an established principal
    "distinct_ips_window",
    "distinct_countries_window",
    "log_event_bytes",
    "rate_vs_baseline",  # rate_window / (principal's EWMA rate + 1)
    "is_failure",
    "is_read",
    "is_write",
    "is_delete",
    "is_list",
    "is_auth",
)

FEATURE_INDEX = {name: i for i, name in enumerate(FEATURE_NAMES)}

HIGH_ENTROPY = 7.5  # bits/byte; compressed or encrypted data sits near 8.0
MIN_HISTORY = 20  # events before a principal's location profile counts as established
# A location first used by an already established principal stays "new" for this long, so
# the whole hijacked session is flagged and not only its first request.
NOVELTY_SECONDS = 3600.0
MAX_WINDOW_EVENTS = 5000  # memory bound per principal / IP
EWMA_ALPHA = 0.02


@dataclass(slots=True)
class _Rec:
    ts: float
    action: Action
    nbytes: int
    key: str | None
    success: bool
    entropy: float | None
    ip: str
    country: str | None


@dataclass(slots=True)
class _PrincipalState:
    window: deque[_Rec] = field(default_factory=lambda: deque(maxlen=MAX_WINDOW_EVENTS))
    ips: dict[str, int] = field(default_factory=dict)
    countries: dict[str, int] = field(default_factory=dict)
    # location -> time it was first used after the principal became established
    novel_ips: dict[str, float] = field(default_factory=dict)
    novel_countries: dict[str, float] = field(default_factory=dict)
    total: int = 0
    ewma_rate: float = 0.0
    last_ts: float = 0.0


@dataclass(slots=True)
class _IpState:
    window: deque[tuple[float, str, bool]] = field(
        default_factory=lambda: deque(maxlen=MAX_WINDOW_EVENTS)
    )


def _ts(dt: datetime) -> float:
    return dt.timestamp()


class FeatureExtractor:
    """Thread-safe, stateful feature extractor.

    ``observe(event)`` records the event and returns its feature dict. State is
    kept in memory only; a restart forgets recent behaviour (bans and alerts
    are persisted elsewhere).
    """

    def __init__(self, window_seconds: int = 300, max_principals: int = 100_000) -> None:
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        self.window_seconds = window_seconds
        self.max_principals = max_principals
        self._principals: dict[str, _PrincipalState] = {}
        self._ips: dict[str, _IpState] = {}
        self._lock = threading.Lock()

    def reset(self) -> None:
        with self._lock:
            self._principals.clear()
            self._ips.clear()

    # ------------------------------------------------------------------ public API
    def observe(self, event: AccessEvent) -> dict[str, float]:
        with self._lock:
            return self._observe(event)

    def observe_vector(self, event: AccessEvent) -> np.ndarray:
        return to_vector(self.observe(event))

    # ------------------------------------------------------------------ internals
    def _evict_if_needed(self) -> None:
        # Crude memory guard: drop the least recently active principals / IPs.
        if len(self._principals) > self.max_principals:
            oldest = sorted(self._principals.items(), key=lambda kv: kv[1].last_ts)
            for name, _ in oldest[: len(oldest) // 10 or 1]:
                del self._principals[name]
        if len(self._ips) > self.max_principals:
            stale = sorted(
                self._ips.items(), key=lambda kv: kv[1].window[-1][0] if kv[1].window else 0.0
            )
            for ip, _ in stale[: len(stale) // 10 or 1]:
                del self._ips[ip]

    def _observe(self, ev: AccessEvent) -> dict[str, float]:
        now = _ts(ev.timestamp)
        ps = self._principals.get(ev.principal)
        if ps is None:
            self._evict_if_needed()
            ps = self._principals[ev.principal] = _PrincipalState()
        ist = self._ips.get(ev.source_ip)
        if ist is None:
            ist = self._ips[ev.source_ip] = _IpState()

        # Tolerate slightly out-of-order events: never move a principal's clock back.
        now = max(now, ps.last_ts)
        ps.last_ts = now
        horizon = now - self.window_seconds

        # Location novelty is judged *before* recording this event.
        established = ps.total >= MIN_HISTORY
        if established and ev.source_ip not in ps.ips:
            ps.novel_ips[ev.source_ip] = now
        if established and ev.country is not None and ev.country not in ps.countries:
            ps.novel_countries[ev.country] = now
        ip_since = ps.novel_ips.get(ev.source_ip)
        new_ip = 1.0 if ip_since is not None and now - ip_since < NOVELTY_SECONDS else 0.0
        country_since = ps.novel_countries.get(ev.country) if ev.country is not None else None
        new_country = (
            1.0 if country_since is not None and now - country_since < NOVELTY_SECONDS else 0.0
        )

        rec = _Rec(
            ts=now,
            action=ev.action,
            nbytes=max(0, ev.bytes_transferred),
            key=ev.object_key,
            success=ev.success,
            entropy=ev.payload_entropy,
            ip=ev.source_ip,
            country=ev.country,
        )
        win = ps.window
        win.append(rec)
        while win and win[0].ts < horizon:
            win.popleft()

        iw = ist.window
        iw.append((now, ev.principal, ev.success))
        while iw and iw[0][0] < horizon:
            iw.popleft()

        ps.total += 1
        # A failed authentication only *claims* the principal: anyone who knows a key id
        # could otherwise "pre-register" their location in the victim's profile with one
        # bad request and later use a stolen secret from there without looking new.
        if not (ev.action is Action.AUTH and not ev.success):
            ps.ips[ev.source_ip] = ps.ips.get(ev.source_ip, 0) + 1
            if ev.country is not None:
                ps.countries[ev.country] = ps.countries.get(ev.country, 0) + 1

        # ---- aggregate the principal window
        n = len(win)
        one_minute_ago = now - 60
        rate_1m = 0
        bytes_out = bytes_in = 0
        counts = dict.fromkeys(Action, 0)
        failures = 0
        objects: set[str] = set()
        read_keys: set[str] = set()
        write_entropies: list[float] = []
        write_keys: list[str | None] = []
        ips: set[str] = set()
        countries: set[str] = set()
        for r in win:
            if r.ts >= one_minute_ago:
                rate_1m += 1
            counts[r.action] += 1
            if not r.success:
                failures += 1
            if r.key is not None:
                objects.add(r.key)
            if r.action is Action.READ and r.success:
                bytes_out += r.nbytes
                if r.key is not None:
                    read_keys.add(r.key)
            elif r.action is Action.WRITE:
                bytes_in += r.nbytes
                write_keys.append(r.key)
                if r.entropy is not None:
                    write_entropies.append(r.entropy)
            ips.add(r.ip)
            if r.country is not None:
                countries.add(r.country)

        writes = counts[Action.WRITE]
        mean_entropy = float(np.mean(write_entropies)) if write_entropies else 0.0
        high_entropy_ratio = (
            sum(1 for e in write_entropies if e >= HIGH_ENTROPY) / writes if writes else 0.0
        )
        overwrite_ratio = (
            sum(1 for k in write_keys if k is not None and k in read_keys) / writes
            if writes
            else 0.0
        )

        ip_failures = sum(1 for _, _, ok in iw if not ok)
        ip_principals = len({p for _, p, _ in iw})

        rate_vs_baseline = n / (ps.ewma_rate + 1.0)
        ps.ewma_rate = (1 - EWMA_ALPHA) * ps.ewma_rate + EWMA_ALPHA * n

        hour = (ev.timestamp.hour + ev.timestamp.minute / 60.0) if ev.timestamp else 0.0
        angle = 2 * math.pi * hour / 24.0

        feats = {
            "rate_1m": float(rate_1m),
            "rate_window": float(n),
            "log_bytes_out_window": math.log1p(bytes_out),
            "log_bytes_in_window": math.log1p(bytes_in),
            "distinct_objects_window": float(len(objects)),
            "read_ratio": counts[Action.READ] / n,
            "write_ratio": writes / n,
            "delete_ratio": counts[Action.DELETE] / n,
            "list_ratio": counts[Action.LIST] / n,
            "failure_ratio": failures / n,
            "ip_failures_window": float(ip_failures),
            "ip_distinct_principals": float(ip_principals),
            "mean_write_entropy": mean_entropy,
            "high_entropy_write_ratio": high_entropy_ratio,
            "overwrite_ratio": overwrite_ratio,
            "hour_sin": math.sin(angle),
            "hour_cos": math.cos(angle),
            "off_hours": 1.0 if (hour >= 22 or hour < 6) else 0.0,
            "new_ip": new_ip,
            "new_country": new_country,
            "distinct_ips_window": float(len(ips)),
            "distinct_countries_window": float(len(countries)),
            "log_event_bytes": math.log1p(max(0, ev.bytes_transferred)),
            "rate_vs_baseline": rate_vs_baseline,
            "is_failure": 0.0 if ev.success else 1.0,
            "is_read": 1.0 if ev.action is Action.READ else 0.0,
            "is_write": 1.0 if ev.action is Action.WRITE else 0.0,
            "is_delete": 1.0 if ev.action is Action.DELETE else 0.0,
            "is_list": 1.0 if ev.action is Action.LIST else 0.0,
            "is_auth": 1.0 if ev.action is Action.AUTH else 0.0,
        }
        return feats


def to_vector(features: dict[str, float]) -> np.ndarray:
    return np.array([features[name] for name in FEATURE_NAMES], dtype=np.float64)


def build_matrix(
    events: Iterable[AccessEvent], window_seconds: int = 300
) -> tuple[np.ndarray, list[AttackType]]:
    """Run events (sorted by time) through a fresh extractor.

    Returns the feature matrix and the label of each row (NORMAL when the
    event carries no label).
    """
    fx = FeatureExtractor(window_seconds=window_seconds)
    rows: list[np.ndarray] = []
    labels: list[AttackType] = []
    for ev in events:
        rows.append(fx.observe_vector(ev))
        labels.append(ev.label or AttackType.NORMAL)
    if not rows:
        return np.empty((0, len(FEATURE_NAMES))), labels
    return np.vstack(rows), labels
