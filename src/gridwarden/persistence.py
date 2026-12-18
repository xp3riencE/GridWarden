"""SQLite persistence for API keys, access events, alerts, bans and bucket lockdowns.

Design notes
------------
* Standard library ``sqlite3`` only. One connection opened with
  ``check_same_thread=False`` and guarded by a re-entrant lock, so a single
  :class:`Database` instance can be shared by every request-handling thread.
* File databases use the WAL journal (readers never block the writer) and the
  file is created with mode ``0600`` because it holds API-key hashes.
* Every query is parameterised; no user input is ever formatted into SQL.
* Datetimes are stored as ISO-8601 UTC strings with a fixed layout
  (``YYYY-MM-DDTHH:MM:SS.ffffff+00:00``) so lexical order equals time order.
* API keys look like ``gw_<key_id>_<secret>`` (keys issued by v0.1.0 start with the
  legacy ``jym_`` prefix and still verify). Only ``sha256(secret)`` is
  stored and the comparison is constant time. The plaintext key is returned
  exactly once by :meth:`Database.create_api_key` and never stored or logged.
* The events table is an audit trail of every request, so it grows quickly:
  call :meth:`Database.prune_events` periodically to keep it bounded.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from gridwarden.models import (
    AccessEvent,
    Alert,
    ApiKey,
    AttackType,
    Ban,
    BanKind,
    Detection,
    Severity,
    Verdict,
    utcnow,
)
from gridwarden.storage.base import BUCKET_RE

logger = logging.getLogger(__name__)

SCHEMA_VERSION = 1

KEY_PREFIX = "gw_"
# Prefix of API keys issued by v0.1.0 (the project was then named JyuneslyMer). Such keys
# keep working; new keys are always issued with KEY_PREFIX.
LEGACY_KEY_PREFIX = "jym_"
KEY_ID_HEX_LEN = 12
SECRET_BYTES = 32
# secrets.token_urlsafe(32) yields 43 characters from the URL-safe base64 alphabet.
_SECRET_LEN = 43
_KEY_RE = re.compile(
    rf"(?:{re.escape(KEY_PREFIX)}|{re.escape(LEGACY_KEY_PREFIX)})"
    rf"(?P<key_id>[0-9a-f]{{{KEY_ID_HEX_LEN}}})_(?P<secret>[A-Za-z0-9_-]{{{_SECRET_LEN}}})"
)
_KEY_ID_RE = re.compile(rf"[0-9a-f]{{{KEY_ID_HEX_LEN}}}")
_MAX_KEY_INPUT_LEN = 256
_MAX_NAME_LEN = 200
_MAX_REASON_LEN = 1000
_MAX_LIST_LIMIT = 10_000
# Upper bound on the number of hourly buckets returned by stats() (the most recent are kept).
MAX_TIMELINE_BUCKETS = 24 * 31

# A fixed, valid-looking hash used when the key id is unknown so verification of an unknown
# key costs the same as verification of a known one.
_DUMMY_HASH = hashlib.sha256(b"gridwarden-dummy-secret").hexdigest()

_SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_version (
    version     INTEGER NOT NULL,
    applied_at  TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
    key_id          TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    secret_hash     TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    revoked         INTEGER NOT NULL DEFAULT 0,
    revoked_reason  TEXT,
    revoked_at      TEXT,
    allowed_buckets TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS events (
    event_id          TEXT PRIMARY KEY,
    timestamp         TEXT NOT NULL,
    principal         TEXT NOT NULL,
    source_ip         TEXT NOT NULL,
    user_agent        TEXT NOT NULL DEFAULT '',
    action            TEXT NOT NULL,
    bucket            TEXT NOT NULL DEFAULT '',
    object_key        TEXT,
    bytes_transferred INTEGER NOT NULL DEFAULT 0,
    success           INTEGER NOT NULL,
    country           TEXT,
    payload_entropy   REAL,
    label             TEXT,
    risk_score        REAL,
    verdict           TEXT,
    attack_type       TEXT,
    attack_confidence REAL,
    anomaly_score     REAL,
    reasons           TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events (timestamp);
CREATE INDEX IF NOT EXISTS idx_events_principal ON events (principal, timestamp);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id      TEXT PRIMARY KEY,
    created_at    TEXT NOT NULL,
    event_id      TEXT NOT NULL,
    principal     TEXT NOT NULL,
    source_ip     TEXT NOT NULL,
    bucket        TEXT NOT NULL DEFAULT '',
    attack_type   TEXT NOT NULL,
    severity      TEXT NOT NULL,
    risk_score    REAL NOT NULL,
    verdict       TEXT NOT NULL,
    reasons       TEXT NOT NULL DEFAULT '[]',
    actions_taken TEXT NOT NULL DEFAULT '[]',
    acknowledged  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts (created_at);
CREATE INDEX IF NOT EXISTS idx_alerts_dedup
    ON alerts (principal, source_ip, attack_type, created_at);

CREATE TABLE IF NOT EXISTS bans (
    ban_id     TEXT PRIMARY KEY,
    kind       TEXT NOT NULL,
    value      TEXT NOT NULL,
    reason     TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT,
    lifted_at  TEXT
);
CREATE INDEX IF NOT EXISTS idx_bans_lookup ON bans (kind, value);

CREATE TABLE IF NOT EXISTS lockdowns (
    bucket    TEXT PRIMARY KEY,
    reason    TEXT NOT NULL,
    locked_at TEXT NOT NULL
);
"""


# --------------------------------------------------------------------------------------------
# datetime helpers
# --------------------------------------------------------------------------------------------


def _to_utc(dt: datetime) -> datetime:
    """Return ``dt`` as an aware UTC datetime (naive values are assumed to be UTC)."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _iso(dt: datetime) -> str:
    return _to_utc(dt).isoformat(timespec="microseconds")


def _iso_opt(dt: datetime | None) -> str | None:
    return None if dt is None else _iso(dt)


def _parse(value: str) -> datetime:
    return _to_utc(datetime.fromisoformat(value))


def _parse_opt(value: str | None) -> datetime | None:
    return None if value is None else _parse(value)


def _floor_hour(dt: datetime) -> datetime:
    return _to_utc(dt).replace(minute=0, second=0, microsecond=0)


def _clamp_limit(limit: int) -> int:
    return max(1, min(int(limit), _MAX_LIST_LIMIT))


def _hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def _truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit]


# --------------------------------------------------------------------------------------------
# Legacy (v0.1.0) database file
# --------------------------------------------------------------------------------------------

# Siblings SQLite keeps next to a WAL-mode database file.
_DB_SIDECAR_SUFFIXES = ("-wal", "-shm")


def migrate_legacy_database(legacy_path: Path, path: Path) -> bool:
    """Rename a database file written by v0.1.0 to its current name.

    v0.1.0 stored ``<data_dir>/jyuneslymer.db``; the file is now ``gridwarden.db``. When the
    legacy file exists and the new one does not, the legacy file and its ``-wal`` / ``-shm``
    siblings are renamed (siblings first, so an interrupted rename never separates the
    database from un-checkpointed WAL content). Returns ``True`` when a rename happened.
    """
    legacy_path, path = Path(legacy_path), Path(path)
    if legacy_path == path or path.exists() or not legacy_path.is_file():
        return False
    for suffix in _DB_SIDECAR_SUFFIXES:
        old_sidecar = legacy_path.with_name(legacy_path.name + suffix)
        if old_sidecar.is_file():
            os.replace(old_sidecar, path.with_name(path.name + suffix))
    os.rename(legacy_path, path)
    logger.info("renamed legacy database %s to %s", legacy_path, path)
    return True


# --------------------------------------------------------------------------------------------
# Database
# --------------------------------------------------------------------------------------------


class Database:
    """Thread-safe SQLite store. Use ``Path(":memory:")`` (or ``":memory:"``) for tests."""

    def __init__(self, path: Path | str) -> None:
        self._lock = threading.RLock()
        raw = str(path)
        self._in_memory = raw == ":memory:"
        if not self._in_memory:
            db_path = Path(raw)
            db_path.parent.mkdir(parents=True, exist_ok=True)
            if not db_path.exists():
                # Create the file with restrictive permissions before sqlite opens it.
                fd = os.open(db_path, os.O_CREAT | os.O_WRONLY, 0o600)
                os.close(fd)
            self.path: Path | None = db_path
        else:
            self.path = None
        self._conn = sqlite3.connect(
            raw, check_same_thread=False, timeout=30.0, isolation_level=None
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = ON")
            if not self._in_memory:
                self._conn.execute("PRAGMA journal_mode = WAL")
                self._conn.execute("PRAGMA synchronous = NORMAL")
            self._migrate()

    # -- lifecycle ---------------------------------------------------------------------------

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> Database:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        """Run a block inside an immediate write transaction while holding the lock."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            self._conn.execute("COMMIT")

    def _query(self, sql: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, params).fetchall()

    def _migrate(self) -> None:
        # executescript() commits implicitly, so it cannot run inside _tx(); the DDL is
        # idempotent (IF NOT EXISTS) which makes re-running it on every start safe.
        with self._lock:
            self._conn.executescript(_SCHEMA)
            row = self._conn.execute("SELECT MAX(version) AS v FROM schema_version").fetchone()
            current = row["v"] if row is not None else None
            if current is None:
                self._conn.execute(
                    "INSERT INTO schema_version (version, applied_at) VALUES (?, ?)",
                    (SCHEMA_VERSION, _iso(utcnow())),
                )
            elif current > SCHEMA_VERSION:
                raise RuntimeError(
                    f"database schema version {current} is newer than supported "
                    f"version {SCHEMA_VERSION}; upgrade GridWarden"
                )

    @property
    def schema_version(self) -> int:
        row = self._query("SELECT MAX(version) AS v FROM schema_version")[0]
        return int(row["v"])

    # -- API keys ----------------------------------------------------------------------------

    @staticmethod
    def parse_key_id(plaintext: str) -> str | None:
        """Return the key id of a well-formed API key, without checking the secret."""
        parsed = Database._split_key(plaintext)
        return parsed[0] if parsed else None

    @staticmethod
    def _split_key(plaintext: object) -> tuple[str, str] | None:
        if not isinstance(plaintext, str) or len(plaintext) > _MAX_KEY_INPUT_LEN:
            return None
        match = _KEY_RE.fullmatch(plaintext)
        if match is None:
            return None
        return match.group("key_id"), match.group("secret")

    def create_api_key(
        self, name: str, allowed_buckets: list[str] | None = None
    ) -> tuple[ApiKey, str]:
        """Create a key. Returns ``(record, plaintext)``; the plaintext is shown only once."""
        name = (name or "").strip()
        if not name or len(name) > _MAX_NAME_LEN:
            raise ValueError(f"key name must be 1..{_MAX_NAME_LEN} characters")
        buckets = list(dict.fromkeys(allowed_buckets or []))
        for bucket in buckets:
            if not isinstance(bucket, str) or not BUCKET_RE.fullmatch(bucket) or ".." in bucket:
                raise ValueError(f"invalid bucket name: {bucket!r}")
        created_at = utcnow()
        for _ in range(5):
            key_id = secrets.token_hex(KEY_ID_HEX_LEN // 2)
            secret = secrets.token_urlsafe(SECRET_BYTES)
            try:
                with self._tx() as conn:
                    conn.execute(
                        "INSERT INTO api_keys (key_id, name, secret_hash, created_at, "
                        "allowed_buckets) VALUES (?, ?, ?, ?, ?)",
                        (key_id, name, _hash_secret(secret), _iso(created_at), json.dumps(buckets)),
                    )
            except sqlite3.IntegrityError:  # key id collision; astronomically unlikely
                continue
            record = ApiKey(
                key_id=key_id, name=name, created_at=created_at, allowed_buckets=buckets
            )
            logger.info("created API key key_id=%s name=%r", key_id, name)
            return record, f"{KEY_PREFIX}{key_id}_{secret}"
        raise RuntimeError("could not allocate a unique API key id")

    def verify_api_key(self, plaintext: str) -> ApiKey | None:
        """Return the key record if ``plaintext`` is a valid key (revoked keys included).

        Never raises for malformed input; returns ``None`` instead.
        """
        parsed = self._split_key(plaintext)
        if parsed is None:
            return None
        key_id, secret = parsed
        rows = self._query("SELECT * FROM api_keys WHERE key_id = ?", (key_id,))
        stored = rows[0]["secret_hash"] if rows else _DUMMY_HASH
        matches = hmac.compare_digest(_hash_secret(secret), stored)
        if not rows or not matches:
            return None
        return self._row_to_key(rows[0])

    def get_api_key(self, key_id: str) -> ApiKey | None:
        if not isinstance(key_id, str) or not _KEY_ID_RE.fullmatch(key_id):
            return None
        rows = self._query("SELECT * FROM api_keys WHERE key_id = ?", (key_id,))
        return self._row_to_key(rows[0]) if rows else None

    def list_api_keys(self) -> list[ApiKey]:
        rows = self._query("SELECT * FROM api_keys ORDER BY created_at, key_id")
        return [self._row_to_key(r) for r in rows]

    def revoke_api_key(self, key_id: str, reason: str) -> bool:
        """Revoke a key. Returns False if it does not exist or was already revoked."""
        if not isinstance(key_id, str) or not _KEY_ID_RE.fullmatch(key_id):
            return False
        with self._tx() as conn:
            cur = conn.execute(
                "UPDATE api_keys SET revoked = 1, revoked_reason = ?, revoked_at = ? "
                "WHERE key_id = ? AND revoked = 0",
                (_truncate(reason or "revoked", _MAX_REASON_LEN), _iso(utcnow()), key_id),
            )
            changed = cur.rowcount > 0
        if changed:
            logger.warning("revoked API key key_id=%s reason=%r", key_id, reason)
        return changed

    @staticmethod
    def _row_to_key(row: sqlite3.Row) -> ApiKey:
        return ApiKey(
            key_id=row["key_id"],
            name=row["name"],
            created_at=_parse(row["created_at"]),
            revoked=bool(row["revoked"]),
            revoked_reason=row["revoked_reason"],
            allowed_buckets=json.loads(row["allowed_buckets"] or "[]"),
        )

    # -- events ------------------------------------------------------------------------------

    def record_event(self, event: AccessEvent, detection: Detection | None) -> None:
        """Store an event and (optionally) the summary of its detection result."""
        det = detection
        params = (
            event.event_id,
            _iso(event.timestamp),
            event.principal,
            event.source_ip,
            event.user_agent,
            event.action.value,
            event.bucket,
            event.object_key,
            int(event.bytes_transferred),
            int(event.success),
            event.country,
            event.payload_entropy,
            event.label.value if event.label is not None else None,
            det.risk_score if det else None,
            det.verdict.value if det else None,
            det.attack_type.value if det else None,
            det.attack_confidence if det else None,
            det.anomaly_score if det else None,
            json.dumps(det.reasons if det else []),
        )
        with self._tx() as conn:
            conn.execute(
                "INSERT INTO events (event_id, timestamp, principal, source_ip, user_agent, "
                "action, bucket, object_key, bytes_transferred, success, country, "
                "payload_entropy, label, risk_score, verdict, attack_type, attack_confidence, "
                "anomaly_score, reasons) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, "
                "?, ?, ?) "
                "ON CONFLICT(event_id) DO UPDATE SET risk_score = excluded.risk_score, "
                "verdict = excluded.verdict, attack_type = excluded.attack_type, "
                "attack_confidence = excluded.attack_confidence, "
                "anomaly_score = excluded.anomaly_score, reasons = excluded.reasons",
                params,
            )

    def list_events(self, limit: int = 100, principal: str | None = None) -> list[dict[str, Any]]:
        """Most recent events first, as JSON-friendly dicts (timestamps as ISO strings)."""
        if principal is None:
            rows = self._query(
                "SELECT * FROM events ORDER BY timestamp DESC, rowid DESC LIMIT ?",
                (_clamp_limit(limit),),
            )
        else:
            rows = self._query(
                "SELECT * FROM events WHERE principal = ? "
                "ORDER BY timestamp DESC, rowid DESC LIMIT ?",
                (principal, _clamp_limit(limit)),
            )
        return [self._row_to_event_dict(r) for r in rows]

    @staticmethod
    def _row_to_event_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "event_id": row["event_id"],
            "timestamp": row["timestamp"],
            "principal": row["principal"],
            "source_ip": row["source_ip"],
            "user_agent": row["user_agent"],
            "action": row["action"],
            "bucket": row["bucket"],
            "object_key": row["object_key"],
            "bytes_transferred": row["bytes_transferred"],
            "success": bool(row["success"]),
            "country": row["country"],
            "payload_entropy": row["payload_entropy"],
            "label": row["label"],
            "risk_score": row["risk_score"],
            "verdict": row["verdict"],
            "attack_type": row["attack_type"],
            "attack_confidence": row["attack_confidence"],
            "anomaly_score": row["anomaly_score"],
            "reasons": json.loads(row["reasons"] or "[]"),
        }

    def prune_events(self, older_than: datetime) -> int:
        """Delete events with a timestamp strictly before ``older_than``; returns the count."""
        with self._tx() as conn:
            cur = conn.execute("DELETE FROM events WHERE timestamp < ?", (_iso(older_than),))
            deleted = cur.rowcount
        if deleted:
            logger.info("pruned %d events older than %s", deleted, _iso(older_than))
        return deleted

    # -- alerts ------------------------------------------------------------------------------

    def add_alert(self, alert: Alert) -> None:
        with self._tx() as conn:
            conn.execute(
                "INSERT INTO alerts (alert_id, created_at, event_id, principal, source_ip, bucket, "
                "attack_type, severity, risk_score, verdict, reasons, actions_taken, acknowledged) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    alert.alert_id,
                    _iso(alert.created_at),
                    alert.event_id,
                    alert.principal,
                    alert.source_ip,
                    alert.bucket,
                    alert.attack_type.value,
                    alert.severity.value,
                    float(alert.risk_score),
                    alert.verdict.value,
                    json.dumps(alert.reasons),
                    json.dumps(alert.actions_taken),
                    int(alert.acknowledged),
                ),
            )

    def get_alert(self, alert_id: str) -> Alert | None:
        rows = self._query("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,))
        return self._row_to_alert(rows[0]) if rows else None

    def list_alerts(
        self,
        limit: int = 100,
        severity: Severity | None = None,
        unacknowledged_only: bool = False,
    ) -> list[Alert]:
        sev = Severity(severity).value if severity is not None else None
        rows = self._query(
            "SELECT * FROM alerts WHERE (? IS NULL OR severity = ?) "
            "AND (? = 0 OR acknowledged = 0) "
            "ORDER BY created_at DESC, rowid DESC LIMIT ?",
            (sev, sev, int(bool(unacknowledged_only)), _clamp_limit(limit)),
        )
        return [self._row_to_alert(r) for r in rows]

    def find_recent_alert(
        self, principal: str, source_ip: str, attack_type: AttackType, since: datetime
    ) -> Alert | None:
        """Newest alert for the same (principal, source_ip, attack_type) since ``since``."""
        rows = self._query(
            "SELECT * FROM alerts WHERE principal = ? AND source_ip = ? AND attack_type = ? "
            "AND created_at >= ? ORDER BY created_at DESC LIMIT 1",
            (principal, source_ip, AttackType(attack_type).value, _iso(since)),
        )
        return self._row_to_alert(rows[0]) if rows else None

    def acknowledge_alert(self, alert_id: str) -> bool:
        """Mark an alert acknowledged. Returns False if unknown or already acknowledged."""
        with self._tx() as conn:
            cur = conn.execute(
                "UPDATE alerts SET acknowledged = 1 WHERE alert_id = ? AND acknowledged = 0",
                (alert_id,),
            )
            return cur.rowcount > 0

    @staticmethod
    def _row_to_alert(row: sqlite3.Row) -> Alert:
        return Alert(
            alert_id=row["alert_id"],
            created_at=_parse(row["created_at"]),
            event_id=row["event_id"],
            principal=row["principal"],
            source_ip=row["source_ip"],
            bucket=row["bucket"],
            attack_type=AttackType(row["attack_type"]),
            severity=Severity(row["severity"]),
            risk_score=row["risk_score"],
            verdict=Verdict(row["verdict"]),
            reasons=json.loads(row["reasons"] or "[]"),
            actions_taken=json.loads(row["actions_taken"] or "[]"),
            acknowledged=bool(row["acknowledged"]),
        )

    # -- bans --------------------------------------------------------------------------------

    def add_ban(self, ban: Ban) -> None:
        with self._tx() as conn:
            conn.execute(
                "INSERT INTO bans (ban_id, kind, value, reason, created_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    ban.ban_id,
                    BanKind(ban.kind).value,
                    ban.value,
                    _truncate(ban.reason, _MAX_REASON_LEN),
                    _iso(ban.created_at),
                    _iso_opt(ban.expires_at),
                ),
            )
        logger.warning(
            "added %s ban value=%s expires_at=%s", ban.kind.value, ban.value, ban.expires_at
        )

    def active_ban(self, kind: BanKind, value: str, now: datetime | None = None) -> Ban | None:
        """The longest-lasting active (not lifted, not expired) ban on ``value``, if any."""
        now_iso = _iso(now or utcnow())
        rows = self._query(
            "SELECT * FROM bans WHERE kind = ? AND value = ? AND lifted_at IS NULL "
            "AND (expires_at IS NULL OR expires_at > ?) "
            "ORDER BY expires_at IS NULL DESC, expires_at DESC LIMIT 1",
            (BanKind(kind).value, value, now_iso),
        )
        return self._row_to_ban(rows[0]) if rows else None

    def list_bans(self, active_only: bool = True, now: datetime | None = None) -> list[Ban]:
        if active_only:
            rows = self._query(
                "SELECT * FROM bans WHERE lifted_at IS NULL "
                "AND (expires_at IS NULL OR expires_at > ?) ORDER BY created_at DESC",
                (_iso(now or utcnow()),),
            )
        else:
            rows = self._query("SELECT * FROM bans ORDER BY created_at DESC")
        return [self._row_to_ban(r) for r in rows]

    def lift_ban(self, ban_id: str) -> bool:
        """Lift a ban. Returns False if unknown or already lifted."""
        with self._tx() as conn:
            cur = conn.execute(
                "UPDATE bans SET lifted_at = ? WHERE ban_id = ? AND lifted_at IS NULL",
                (_iso(utcnow()), ban_id),
            )
            changed = cur.rowcount > 0
        if changed:
            logger.info("lifted ban ban_id=%s", ban_id)
        return changed

    @staticmethod
    def _row_to_ban(row: sqlite3.Row) -> Ban:
        return Ban(
            ban_id=row["ban_id"],
            kind=BanKind(row["kind"]),
            value=row["value"],
            reason=row["reason"],
            created_at=_parse(row["created_at"]),
            expires_at=_parse_opt(row["expires_at"]),
        )

    # -- bucket lockdown ---------------------------------------------------------------------

    def lock_bucket(self, bucket: str, reason: str) -> None:
        """Put a bucket into read-only lockdown (idempotent; keeps the original lock time)."""
        with self._tx() as conn:
            conn.execute(
                "INSERT INTO lockdowns (bucket, reason, locked_at) VALUES (?, ?, ?) "
                "ON CONFLICT(bucket) DO UPDATE SET reason = excluded.reason",
                (bucket, _truncate(reason, _MAX_REASON_LEN), _iso(utcnow())),
            )
        logger.warning("locked bucket %r: %s", bucket, reason)

    def unlock_bucket(self, bucket: str) -> bool:
        with self._tx() as conn:
            cur = conn.execute("DELETE FROM lockdowns WHERE bucket = ?", (bucket,))
            changed = cur.rowcount > 0
        if changed:
            logger.info("unlocked bucket %r", bucket)
        return changed

    def is_bucket_locked(self, bucket: str) -> bool:
        return bool(self._query("SELECT 1 FROM lockdowns WHERE bucket = ?", (bucket,)))

    def list_lockdowns(self) -> list[dict[str, Any]]:
        rows = self._query("SELECT * FROM lockdowns ORDER BY locked_at DESC")
        return [
            {"bucket": r["bucket"], "reason": r["reason"], "locked_at": r["locked_at"]}
            for r in rows
        ]

    # -- statistics --------------------------------------------------------------------------

    def stats(self, since: datetime | None = None) -> dict[str, Any]:
        """Aggregate counters for the dashboard.

        Event counters and the hourly ``timeline`` cover events at/after ``since`` (all events
        when ``None``). ``alerts_open``, ``active_bans``, ``locked_buckets`` and
        ``revoked_keys`` describe the current state. The timeline has one entry per hour with
        no gaps; with ``since`` it runs from ``since`` to the current hour, otherwise from the
        first to the last stored event. At most :data:`MAX_TIMELINE_BUCKETS` (most recent)
        entries are returned.
        """
        now = utcnow()
        since_iso = _iso(since) if since is not None else ""
        params = (since_iso,)
        with self._lock:
            total = self._conn.execute(
                "SELECT COUNT(*) AS n FROM events WHERE timestamp >= ?", params
            ).fetchone()["n"]
            verdict_rows = self._conn.execute(
                "SELECT verdict, COUNT(*) AS n FROM events WHERE timestamp >= ? "
                "AND verdict IS NOT NULL GROUP BY verdict",
                params,
            ).fetchall()
            attack_rows = self._conn.execute(
                "SELECT attack_type, COUNT(*) AS n FROM events WHERE timestamp >= ? "
                "AND attack_type IS NOT NULL GROUP BY attack_type",
                params,
            ).fetchall()
            timeline_rows = self._conn.execute(
                "SELECT substr(timestamp, 1, 13) AS hour, "
                "SUM(verdict = 'allow') AS allow, SUM(verdict = 'alert') AS alert, "
                "SUM(verdict = 'block') AS block FROM events WHERE timestamp >= ? "
                "GROUP BY hour ORDER BY hour",
                params,
            ).fetchall()
            alerts_open = self._conn.execute(
                "SELECT COUNT(*) AS n FROM alerts WHERE acknowledged = 0"
            ).fetchone()["n"]
            active_bans = self._conn.execute(
                "SELECT COUNT(*) AS n FROM bans WHERE lifted_at IS NULL "
                "AND (expires_at IS NULL OR expires_at > ?)",
                (_iso(now),),
            ).fetchone()["n"]
            locked = self._conn.execute("SELECT COUNT(*) AS n FROM lockdowns").fetchone()["n"]
            revoked = self._conn.execute(
                "SELECT COUNT(*) AS n FROM api_keys WHERE revoked = 1"
            ).fetchone()["n"]

        by_verdict = {v.value: 0 for v in Verdict}
        for r in verdict_rows:
            if r["verdict"] in by_verdict:
                by_verdict[r["verdict"]] = int(r["n"])
        by_attack_type = {a.value: 0 for a in AttackType}
        for r in attack_rows:
            if r["attack_type"] in by_attack_type:
                by_attack_type[r["attack_type"]] = int(r["n"])

        return {
            "total_events": int(total),
            "by_verdict": by_verdict,
            "by_attack_type": by_attack_type,
            "alerts_open": int(alerts_open),
            "active_bans": int(active_bans),
            "locked_buckets": int(locked),
            "revoked_keys": int(revoked),
            "timeline": self._build_timeline(timeline_rows, since, now),
        }

    @staticmethod
    def _build_timeline(
        rows: list[sqlite3.Row], since: datetime | None, now: datetime
    ) -> list[dict[str, Any]]:
        counts: dict[datetime, dict[str, int]] = {}
        for r in rows:
            hour = datetime.fromisoformat(f"{r['hour']}:00:00+00:00")
            counts[hour] = {
                "allow": int(r["allow"] or 0),
                "alert": int(r["alert"] or 0),
                "block": int(r["block"] or 0),
            }
        if since is not None:
            start = _floor_hour(since)
            end = max([_floor_hour(now), *counts.keys()])
        elif counts:
            start, end = min(counts), max(counts)
        else:
            return []
        n_buckets = int((end - start) / timedelta(hours=1)) + 1
        if n_buckets > MAX_TIMELINE_BUCKETS:
            start = end - timedelta(hours=MAX_TIMELINE_BUCKETS - 1)
            n_buckets = MAX_TIMELINE_BUCKETS
        empty = {"allow": 0, "alert": 0, "block": 0}
        timeline: list[dict[str, Any]] = []
        for i in range(n_buckets):
            hour = start + timedelta(hours=i)
            timeline.append({"bucket_start": hour.isoformat(), **counts.get(hour, empty)})
        return timeline
