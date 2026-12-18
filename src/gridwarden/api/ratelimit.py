"""A tiny in-memory failure limiter (used to slow down admin-token guessing)."""

from __future__ import annotations

import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable

__all__ = ["FailureLimiter"]


class FailureLimiter:
    """Counts failures per key in a sliding window; ``blocked(key)`` once over the limit.

    Memory is bounded: at most ``max_keys`` keys are tracked (least recently failed keys are
    evicted first).
    """

    def __init__(
        self,
        max_failures: int = 10,
        window_seconds: float = 300.0,
        max_keys: int = 10_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_failures < 1 or window_seconds <= 0 or max_keys < 1:
            raise ValueError("invalid limiter configuration")
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self.max_keys = max_keys
        self._clock = clock
        self._failures: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()

    def _prune(self, key: str, now: float) -> deque[float] | None:
        q = self._failures.get(key)
        if q is None:
            return None
        while q and now - q[0] > self.window_seconds:
            q.popleft()
        if not q:
            del self._failures[key]
            return None
        return q

    def blocked(self, key: str) -> bool:
        with self._lock:
            q = self._prune(key, self._clock())
            return q is not None and len(q) >= self.max_failures

    def record_failure(self, key: str) -> None:
        with self._lock:
            now = self._clock()
            q = self._prune(key, now)
            if q is None:
                q = deque(maxlen=self.max_failures)
                self._failures[key] = q
            q.append(now)
            self._failures.move_to_end(key)
            while len(self._failures) > self.max_keys:
                self._failures.popitem(last=False)

    def reset(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)
