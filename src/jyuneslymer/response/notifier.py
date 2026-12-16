"""Alert notification sinks.

A :class:`Notifier` receives every alert the responder creates. Implementations must be
fast and must never raise: notification is best effort and must not slow down or break
request handling. :class:`WebhookNotifier` therefore hands alerts to a background worker
through a bounded queue and drops (and logs) alerts when the queue is full.
"""

from __future__ import annotations

import logging
import queue
import threading
from typing import Protocol, runtime_checkable
from urllib.parse import urlsplit

import httpx

from jyuneslymer.models import Alert

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT_SECONDS = 5.0
DEFAULT_MAX_QUEUE = 1000

_STOP = object()


@runtime_checkable
class Notifier(Protocol):
    def notify(self, alert: Alert) -> None:
        """Deliver an alert. Must not raise and should not block."""
        ...


class NullNotifier:
    """Notifier that discards every alert."""

    def notify(self, alert: Alert) -> None:
        return None

    def close(self) -> None:
        return None


class WebhookNotifier:
    """POST every alert as JSON to a webhook (Slack/Teams bridge, SIEM, SOAR, ...).

    Delivery happens on a daemon thread. The webhook URL often embeds a secret token, so
    only its scheme and host are ever logged.
    """

    def __init__(
        self,
        url: str,
        *,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        max_queue: int = DEFAULT_MAX_QUEUE,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("webhook URL must be an absolute http(s) URL")
        if max_queue < 1:
            raise ValueError("max_queue must be >= 1")
        self._url = url
        self._display = f"{parts.scheme}://{parts.hostname}"
        self._queue: queue.Queue[object] = queue.Queue(maxsize=max_queue)
        self._closed = threading.Event()
        self._client = httpx.Client(timeout=timeout, transport=transport, follow_redirects=False)
        self.sent = 0
        self.failed = 0
        self.dropped = 0
        self._worker = threading.Thread(target=self._run, name="jym-webhook-notifier", daemon=True)
        self._worker.start()

    def notify(self, alert: Alert) -> None:
        if self._closed.is_set():
            logger.debug("webhook notifier closed; dropping alert %s", alert.alert_id)
            return
        try:
            self._queue.put_nowait(alert)
        except queue.Full:
            self.dropped += 1
            logger.warning(
                "webhook queue full; dropping alert %s for %s", alert.alert_id, self._display
            )

    def close(self, timeout: float = 10.0) -> None:
        """Stop accepting alerts, deliver what is queued (up to ``timeout``) and stop."""
        if self._closed.is_set():
            return
        self._closed.set()
        try:
            self._queue.put(_STOP, timeout=timeout)
        except queue.Full:
            logger.warning("webhook queue still full on close; pending alerts are discarded")
        self._worker.join(timeout=timeout)
        self._client.close()

    def _run(self) -> None:
        while True:
            try:
                item = self._queue.get(timeout=0.5)
            except queue.Empty:
                if self._closed.is_set():
                    return
                continue
            try:
                if item is _STOP:
                    return
                if isinstance(item, Alert):
                    self._deliver(item)
            finally:
                self._queue.task_done()

    def _deliver(self, alert: Alert) -> None:
        try:
            response = self._client.post(
                self._url,
                json=alert.model_dump(mode="json"),
                headers={"User-Agent": "JyuneslyMer-Notifier/1.0"},
            )
        except Exception as exc:  # network errors, timeouts, ...
            self.failed += 1
            logger.warning(
                "webhook delivery of alert %s to %s failed: %s",
                alert.alert_id,
                self._display,
                type(exc).__name__,
            )
            return
        if response.status_code >= 400:
            self.failed += 1
            logger.warning(
                "webhook %s rejected alert %s with HTTP %d",
                self._display,
                alert.alert_id,
                response.status_code,
            )
        else:
            self.sent += 1
