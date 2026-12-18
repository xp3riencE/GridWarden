"""The gateway's service container.

:func:`build_services` wires every component together from :class:`Settings`: the
SQLite database, the storage backend, the envelope cipher, the detection engine and the
responder. One :class:`Services` instance lives for the lifetime of the FastAPI app
(created in the lifespan handler, closed on shutdown).
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from ..config import Settings
from ..crypto import EnvelopeCipher, decode_master_key, load_or_create_master_key
from ..detection import DetectionEngine
from ..models import utcnow
from ..persistence import Database, migrate_legacy_database
from ..response import Responder
from ..storage import StorageBackend, create_storage
from .ratelimit import FailureLimiter

__all__ = [
    "MASTER_KEY_FILE",
    "Services",
    "UploadBudget",
    "build_services",
    "resolve_master_key",
]

logger = logging.getLogger(__name__)

MASTER_KEY_FILE = "master.key"


def resolve_master_key(settings: Settings) -> bytes:
    """The master key from ``settings.master_key`` or ``<data_dir>/master.key``."""
    if settings.master_key is not None:
        return decode_master_key(settings.master_key.get_secret_value())
    return load_or_create_master_key(Path(settings.data_dir) / MASTER_KEY_FILE)


def _ensure_data_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink():
        logger.warning("data directory %s is a symlink", path)
    mode = path.stat().st_mode & 0o777
    if mode & 0o077:
        logger.warning("data directory %s is accessible by group/others (mode %o)", path, mode)


class UploadBudget:
    """Global budget for request bodies buffered in memory by concurrent uploads."""

    def __init__(self, limit: int) -> None:
        self.limit = max(0, int(limit))
        self._used = 0
        self._lock = threading.Lock()

    @property
    def used(self) -> int:
        return self._used

    def reserve(self, nbytes: int) -> bool:
        """Reserve ``nbytes``; False (nothing reserved) if the budget would be exceeded."""
        with self._lock:
            if self._used + nbytes > self.limit:
                return False
            self._used += nbytes
            return True

    def release(self, nbytes: int) -> None:
        with self._lock:
            self._used = max(0, self._used - nbytes)


@dataclass
class Services:
    """Everything a request handler needs. Thread-safe components only."""

    settings: Settings
    db: Database
    storage: StorageBackend
    cipher: EnvelopeCipher
    engine: DetectionEngine
    responder: Responder
    admin_limiter: FailureLimiter = field(default_factory=FailureLimiter)
    #: Timestamp source for access events (injectable for deterministic tests).
    clock: Callable[[], datetime] = utcnow
    upload_budget: UploadBudget | None = None
    _training_thread: threading.Thread | None = None

    def __post_init__(self) -> None:
        if self.upload_budget is None:
            self.upload_budget = UploadBudget(
                max(self.settings.max_buffered_upload_bytes, self.settings.max_object_size)
            )

    def start_model_bootstrap(self) -> None:
        """Load verified models now; if missing and ``auto_train``, train in the background.

        The gateway serves requests in rules-only mode while training runs, so startup is
        never blocked by a (potentially minute-long) training run.
        """
        if self.engine.load_models():
            return
        if not self.settings.auto_train:
            logger.warning("no usable detection models and auto_train is off: rules-only mode")
            return
        logger.info(
            "no usable detection models: training in the background (rules-only "
            "protection is active meanwhile)"
        )
        thread = threading.Thread(target=self._bootstrap, name="gw-model-bootstrap", daemon=True)
        self._training_thread = thread
        thread.start()

    def _bootstrap(self) -> None:
        try:
            self.engine.bootstrap()
        except Exception:  # never let a background failure go unnoticed
            logger.exception("background model bootstrap failed: rules-only mode")
        else:
            logger.info("model bootstrap finished (models_ready=%s)", self.engine.models_ready)

    @property
    def training_in_progress(self) -> bool:
        thread = self._training_thread
        return thread is not None and thread.is_alive()

    def wait_for_models(self, timeout: float | None = None) -> bool:
        """Block until a background training run finished; returns ``models_ready``."""
        thread = self._training_thread
        if thread is not None:
            thread.join(timeout)
        return self.engine.models_ready

    def close(self) -> None:
        try:
            self.responder.close()
        finally:
            self.db.close()


def build_services(settings: Settings) -> Services:
    """Create all components. Raises on misconfiguration (fail closed at startup)."""
    data_dir = Path(settings.data_dir)
    _ensure_data_dir(data_dir)
    cipher = EnvelopeCipher(resolve_master_key(settings))
    storage = create_storage(settings)
    migrate_legacy_database(settings.legacy_database_path, settings.database_path)
    db = Database(settings.database_path)
    try:
        engine = DetectionEngine(settings)
        # With notifier=None the responder creates (and owns) a WebhookNotifier when
        # settings.webhook_url is set, else a NullNotifier.
        responder = Responder(db, settings, None)
    except Exception:
        db.close()
        raise
    return Services(
        settings=settings, db=db, storage=storage, cipher=cipher, engine=engine, responder=responder
    )
