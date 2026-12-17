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

Location trust
--------------
Once a principal is established (``MIN_HISTORY`` events), a source IP or country it has
not used before is *novel* (``new_ip`` / ``new_country`` = 1) until it has earned trust:
at least ``TRUST_MIN_CLEAN_EVENTS`` *clean* requests from there that are older than
``TRUST_CONFIRM_LAG`` seconds, the first of them at least ``TRUST_MIN_SECONDS`` ago. A
request is clean when it succeeded and the detection engine let it through without an
alert (:meth:`FeatureExtractor.confirm`); an extractor created with ``auto_trust=True``
(training) treats every successful request as clean. A single request followed by a
wait therefore no longer makes an attacker's location familiar, and locations seen only
on alerted or blocked requests are never learned.

The lag makes trust depend only on verdicts of requests at least ``TRUST_CONFIRM_LAG``
seconds old, so batched evaluation (which learns verdicts a little later) computes the
same features as one-by-one evaluation.
"""

from __future__ import annotations

import math
import threading
from bisect import insort
from collections import OrderedDict, deque
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime

import numpy as np

from .models import AccessEvent, Action, AttackType

FEATURE_VERSION = 3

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
    "distinct_countries_window",  # unknown (no geo information) counts as one "country"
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
# A location first used by an already established principal stays "new" at least this long
# (so the whole hijacked session is flagged) and until it earned trust (see module doc).
NOVELTY_SECONDS = 3600.0
TRUST_MIN_CLEAN_EVENTS = 10  # clean requests from a novel location before it is trusted
TRUST_MIN_SECONDS = 6 * 3600.0  # ... the first of them at least this long ago
TRUST_CONFIRM_LAG = NOVELTY_SECONDS  # only clean requests at least this old count
UNKNOWN_COUNTRY = "??"  # requests without geo information (no geo header / anonymiser)
MAX_WINDOW_EVENTS = 5000  # memory bound per principal / IP
MAX_LOCATIONS_PER_PRINCIPAL = 1024  # memory bound for known / novel locations
LONG_WINDOW_SECONDS = 3600.0  # horizon of the long-window counters (rule context)
MAX_LONG_WINDOW_EVENTS = 4096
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
class _Novelty:
    """A location an established principal started using; novel until trusted."""

    since: float  # first use (reset by failed authentications before the first success)
    clean: list[float] = field(default_factory=list)  # oldest clean request times (<= N)

    def trusted(self, now: float) -> bool:
        clean = self.clean
        return (
            len(clean) >= TRUST_MIN_CLEAN_EVENTS
            and clean[TRUST_MIN_CLEAN_EVENTS - 1] <= now - TRUST_CONFIRM_LAG
            and clean[0] <= now - TRUST_MIN_SECONDS
            and self.since <= now - NOVELTY_SECONDS
        )

    def add_clean(self, ts: float) -> None:
        if len(self.clean) < TRUST_MIN_CLEAN_EVENTS:
            insort(self.clean, ts)
        elif ts < self.clean[-1]:  # out-of-order confirmation of an older request
            insort(self.clean, ts)
            self.clean.pop()


@dataclass(slots=True)
class _PrincipalState:
    window: deque[_Rec] = field(default_factory=lambda: deque(maxlen=MAX_WINDOW_EVENTS))
    ips: dict[str, int] = field(default_factory=dict)
    countries: dict[str, int] = field(default_factory=dict)
    # locations first used after the principal became established, until trusted
    novel_ips: dict[str, _Novelty] = field(default_factory=dict)
    novel_countries: dict[str, _Novelty] = field(default_factory=dict)
    deletes: deque[float] = field(default_factory=lambda: deque(maxlen=MAX_LONG_WINDOW_EVENTS))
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


def _bounded_put(known: dict[str, int], novel: dict[str, _Novelty], key: str) -> None:
    """Count a use of ``key`` in ``known``, keeping both maps within the memory bound.

    Evicting a location forgets it completely (known *and* novel), so flooding a
    principal with locations can only make locations look new again, never trusted.
    """
    known[key] = known.get(key, 0) + 1
    if len(known) > MAX_LOCATIONS_PER_PRINCIPAL:
        victim = min((k for k in known if k != key), key=known.__getitem__)
        del known[victim]
        novel.pop(victim, None)


def _mark_novel(known: dict[str, int], novel: dict[str, _Novelty], key: str, now: float
                ) -> None:
    entry = novel.get(key)
    if key not in known:
        # Not yet used successfully: (re)start the novelty period. Failed authentications
        # keep resetting it, so they cannot age a location into familiarity.
        if entry is None:
            if len(novel) >= MAX_LOCATIONS_PER_PRINCIPAL:
                oldest = min(novel, key=lambda k: novel[k].since)
                del novel[oldest]
                known.pop(oldest, None)
            novel[key] = _Novelty(since=now)
        else:
            entry.since = now


def _is_novel(novel: dict[str, _Novelty], key: str | None, now: float) -> bool:
    if key is None:
        return False
    entry = novel.get(key)
    if entry is None:
        return False
    if entry.trusted(now):
        del novel[key]
        return False
    return True


class FeatureExtractor:
    """Thread-safe, stateful feature extractor.

    ``observe(event)`` records the event and returns its feature dict. State is
    kept in memory only; a restart forgets recent behaviour (bans and alerts
    are persisted elsewhere).
    """

    def __init__(
        self,
        window_seconds: int = 300,
        max_principals: int = 100_000,
        *,
        auto_trust: bool = True,
        max_ips: int | None = None,
    ) -> None:
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        self.window_seconds = window_seconds
        self.max_principals = max_principals
        self.max_ips = max_ips if max_ips is not None else max_principals
        # True: every successful request counts as clean for location trust (training);
        # False: only requests passed to confirm() do (live engine, after its verdict).
        self.auto_trust = auto_trust
        self._principals: dict[str, _PrincipalState] = {}
        # Per source IP, least recently seen first. Bounded on insert: unauthenticated
        # requests all share one principal, so new IPs must not depend on new principals.
        self._ips: OrderedDict[str, _IpState] = OrderedDict()
        self._lock = threading.Lock()

    def reset(self) -> None:
        with self._lock:
            self._principals.clear()
            self._ips.clear()

    # ------------------------------------------------------------------ public API
    def observe(self, event: AccessEvent) -> dict[str, float]:
        with self._lock:
            return self._observe(event)[0]

    def observe_with_context(
        self, event: AccessEvent
    ) -> tuple[dict[str, float], dict[str, float]]:
        """Like :meth:`observe`, plus long-horizon counters for the rules (not model input).

        Context keys: ``deletes_long_window`` (successful deletes by the principal in the
        last ``LONG_WINDOW_SECONDS``).
        """
        with self._lock:
            return self._observe(event)

    def confirm(self, event: AccessEvent) -> None:
        """Mark ``event`` as clean (allowed without alert) for location trust."""
        if not event.success:
            return
        with self._lock:
            ps = self._principals.get(event.principal)
            if ps is None:
                return
            self._confirm(ps, event.source_ip, event.country, _ts(event.timestamp))

    @staticmethod
    def _confirm(ps: _PrincipalState, ip: str, country: str | None, ts: float) -> None:
        entry = ps.novel_ips.get(ip)
        if entry is not None:
            entry.add_clean(ts)
        if country is not None:
            centry = ps.novel_countries.get(country)
            if centry is not None:
                centry.add_clean(ts)

    def observe_vector(self, event: AccessEvent) -> np.ndarray:
        return to_vector(self.observe(event))

    # ------------------------------------------------------------------ internals
    def _evict_if_needed(self) -> None:
        # Crude memory guard: drop the least recently active principals.
        if len(self._principals) > self.max_principals:
            oldest = sorted(self._principals.items(), key=lambda kv: kv[1].last_ts)
            for name, _ in oldest[: len(oldest) // 10 or 1]:
                del self._principals[name]

    def _ip_state(self, ip: str) -> _IpState:
        ist = self._ips.get(ip)
        if ist is None:
            while len(self._ips) >= max(1, self.max_ips):
                self._ips.popitem(last=False)  # least recently seen
            ist = self._ips[ip] = _IpState()
        else:
            self._ips.move_to_end(ip)
        return ist

    def _observe(self, ev: AccessEvent) -> tuple[dict[str, float], dict[str, float]]:
        now = _ts(ev.timestamp)
        ps = self._principals.get(ev.principal)
        if ps is None:
            self._evict_if_needed()
            ps = self._principals[ev.principal] = _PrincipalState()
        ist = self._ip_state(ev.source_ip)

        # Tolerate slightly out-of-order events: never move a principal's clock back.
        now = max(now, ps.last_ts)
        ps.last_ts = now
        horizon = now - self.window_seconds

        # Location novelty is judged *before* recording this event.
        established = ps.total >= MIN_HISTORY
        if established:
            _mark_novel(ps.ips, ps.novel_ips, ev.source_ip, now)
            if ev.country is not None:
                _mark_novel(ps.countries, ps.novel_countries, ev.country, now)
        new_ip = 1.0 if _is_novel(ps.novel_ips, ev.source_ip, now) else 0.0
        new_country = 1.0 if _is_novel(ps.novel_countries, ev.country, now) else 0.0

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
            _bounded_put(ps.ips, ps.novel_ips, ev.source_ip)
            if ev.country is not None:
                _bounded_put(ps.countries, ps.novel_countries, ev.country)
        if ev.action is Action.DELETE and ev.success:
            ps.deletes.append(now)
        long_horizon = now - LONG_WINDOW_SECONDS
        while ps.deletes and ps.deletes[0] < long_horizon:
            ps.deletes.popleft()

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
            countries.add(r.country if r.country is not None else UNKNOWN_COUNTRY)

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
        if self.auto_trust and ev.success:
            self._confirm(ps, ev.source_ip, ev.country, now)
        context = {"deletes_long_window": float(len(ps.deletes))}
        return feats, context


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
