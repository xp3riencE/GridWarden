from __future__ import annotations

import hashlib
import os
import stat
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from jyuneslymer.models import (
    AccessEvent,
    Action,
    Alert,
    AttackType,
    Ban,
    BanKind,
    Detection,
    Severity,
    Verdict,
    utcnow,
)
from jyuneslymer.persistence import MAX_TIMELINE_BUCKETS, SCHEMA_VERSION, Database

T0 = datetime(2026, 1, 5, 10, 15, tzinfo=UTC)


@pytest.fixture
def db() -> Database:
    database = Database(":memory:")
    yield database
    database.close()


def make_event(ts: datetime = T0, principal: str = "aaaaaaaaaaaa", **kw: object) -> AccessEvent:
    defaults: dict[str, object] = {
        "timestamp": ts,
        "principal": principal,
        "source_ip": "203.0.113.7",
        "action": Action.READ,
        "bucket": "photos",
        "object_key": "a/b.jpg",
        "bytes_transferred": 1234,
    }
    defaults.update(kw)
    return AccessEvent(**defaults)  # type: ignore[arg-type]


def make_detection(
    event: AccessEvent,
    verdict: Verdict = Verdict.ALLOW,
    attack: AttackType = AttackType.NORMAL,
    score: float = 5.0,
) -> Detection:
    return Detection(
        event_id=event.event_id,
        risk_score=score,
        verdict=verdict,
        attack_type=attack,
        reasons=["because"] if verdict != Verdict.ALLOW else [],
    )


def make_alert(**kw: object) -> Alert:
    defaults: dict[str, object] = {
        "event_id": "e1",
        "principal": "aaaaaaaaaaaa",
        "source_ip": "203.0.113.7",
        "attack_type": AttackType.DATA_EXFILTRATION,
        "severity": Severity.HIGH,
        "risk_score": 85.0,
        "verdict": Verdict.BLOCK,
        "reasons": ["bulk download"],
        "actions_taken": ["banned IP 203.0.113.7 for 3600s"],
    }
    defaults.update(kw)
    return Alert(**defaults)  # type: ignore[arg-type]


# --- schema / file handling -----------------------------------------------------------------


def test_file_database_wal_permissions_and_reopen(tmp_path: Path) -> None:
    path = tmp_path / "sub" / "jym.db"
    db = Database(path)
    record, key = db.create_api_key("svc")
    mode = db._query("PRAGMA journal_mode")[0][0]
    assert mode == "wal"
    assert db.schema_version == SCHEMA_VERSION
    db.close()
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    db2 = Database(path)
    assert db2.verify_api_key(key) == record
    assert db2._query("PRAGMA foreign_keys")[0][0] == 1
    assert db2._query("SELECT COUNT(*) FROM schema_version")[0][0] == 1
    db2.close()


def test_newer_schema_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "jym.db"
    db = Database(path)
    db._query("INSERT INTO schema_version (version, applied_at) VALUES (999, 'x')")
    db.close()
    with pytest.raises(RuntimeError, match="newer"):
        Database(path)


# --- API keys -------------------------------------------------------------------------------


def test_create_and_verify_api_key(db: Database) -> None:
    record, key = db.create_api_key("backup-job", allowed_buckets=["photos", "docs"])
    assert key.startswith(f"jym_{record.key_id}_")
    assert len(record.key_id) == 12
    assert all(c in "0123456789abcdef" for c in record.key_id)
    assert record.allowed_buckets == ["photos", "docs"]
    assert Database.parse_key_id(key) == record.key_id
    verified = db.verify_api_key(key)
    assert verified is not None
    assert verified.key_id == record.key_id
    assert verified.name == "backup-job"
    assert verified.allowed_buckets == ["photos", "docs"]
    assert db.get_api_key(record.key_id) == verified
    assert [k.key_id for k in db.list_api_keys()] == [record.key_id]


def test_plaintext_secret_is_never_stored(db: Database) -> None:
    record, key = db.create_api_key("svc")
    secret = key.split("_", 2)[2]
    row = db._query("SELECT * FROM api_keys WHERE key_id = ?", (record.key_id,))[0]
    stored = " ".join(str(v) for v in tuple(row))
    assert secret not in stored
    assert key not in stored
    assert row["secret_hash"] == hashlib.sha256(secret.encode()).hexdigest()


def test_tampered_secret_is_rejected(db: Database) -> None:
    record, key = db.create_api_key("svc")
    last = key[-1]
    tampered = key[:-1] + ("A" if last != "A" else "B")
    assert db.verify_api_key(tampered) is None
    # Correct secret under another (unknown) key id.
    other_id = "0" * 12 if record.key_id != "0" * 12 else "1" * 12
    assert db.verify_api_key(key.replace(record.key_id, other_id)) is None


@pytest.mark.parametrize(
    "value",
    [
        "",
        "jym_",
        "jym_abc_def",
        "jym_ABCDEFABCDEF_" + "a" * 43,  # uppercase key id
        "jym_abcdefabcdef_" + "a" * 42,  # secret too short
        "jym_abcdefabcdef_" + "a" * 44,  # secret too long
        "jym_abcdefabcdef_" + "a" * 42 + "!",  # bad alphabet
        "xyz_abcdefabcdef_" + "a" * 43,
        "jym_abcdefabcdef_" + "a" * 43 + "\n",
        "jym_abcdefabcdef_" + "a" * 5000,
        "Bearer jym_abcdefabcdef_" + "a" * 43,
        None,
        12345,
        b"jym_abcdefabcdef_" + b"a" * 43,
    ],
)
def test_malformed_keys_return_none(db: Database, value: object) -> None:
    db.create_api_key("svc")
    assert db.verify_api_key(value) is None  # type: ignore[arg-type]
    assert Database.parse_key_id(value) is None  # type: ignore[arg-type]


def test_parse_key_id_does_not_check_secret() -> None:
    assert Database.parse_key_id("jym_abcdefabcdef_" + "a" * 43) == "abcdefabcdef"


def test_revoke_api_key(db: Database) -> None:
    record, key = db.create_api_key("svc")
    assert db.revoke_api_key(record.key_id, "compromised") is True
    assert db.revoke_api_key(record.key_id, "again") is False
    assert db.revoke_api_key("ffffffffffff", "unknown") is False
    assert db.revoke_api_key("'; DROP TABLE api_keys; --", "x") is False
    verified = db.verify_api_key(key)
    assert verified is not None  # revoked keys are still returned...
    assert verified.revoked is True  # ...and the caller checks the flag
    assert verified.revoked_reason == "compromised"


def test_api_key_validation(db: Database) -> None:
    with pytest.raises(ValueError):
        db.create_api_key("")
    with pytest.raises(ValueError):
        db.create_api_key("x" * 500)
    with pytest.raises(ValueError):
        db.create_api_key("svc", allowed_buckets=["../etc"])
    assert db.get_api_key("not-a-key-id") is None
    assert db.get_api_key("abcdefabcdef") is None


# --- events ---------------------------------------------------------------------------------


def test_record_and_list_events(db: Database) -> None:
    e1 = make_event(T0)
    e2 = make_event(T0 + timedelta(seconds=5), principal="bbbbbbbbbbbb", label=AttackType.NORMAL)
    e3 = make_event(T0 + timedelta(seconds=10), action=Action.WRITE, payload_entropy=7.9)
    db.record_event(e1, None)
    db.record_event(e2, make_detection(e2))
    det3 = make_detection(e3, Verdict.BLOCK, AttackType.RANSOMWARE, 95.0)
    db.record_event(e3, det3)

    events = db.list_events()
    assert [e["event_id"] for e in events] == [e3.event_id, e2.event_id, e1.event_id]
    newest = events[0]
    assert newest["verdict"] == "block"
    assert newest["attack_type"] == "ransomware"
    assert newest["risk_score"] == 95.0
    assert newest["reasons"] == ["because"]
    assert newest["action"] == "write"
    assert newest["payload_entropy"] == 7.9
    assert datetime.fromisoformat(newest["timestamp"]) == e3.timestamp
    assert events[2]["verdict"] is None
    assert events[2]["reasons"] == []
    assert events[1]["label"] == "normal"

    assert [e["event_id"] for e in db.list_events(principal="bbbbbbbbbbbb")] == [e2.event_id]
    assert len(db.list_events(limit=2)) == 2


def test_record_event_twice_updates_detection(db: Database) -> None:
    ev = make_event()
    db.record_event(ev, None)
    db.record_event(ev, make_detection(ev, Verdict.ALERT, AttackType.ENUMERATION, 60))
    events = db.list_events()
    assert len(events) == 1
    assert events[0]["verdict"] == "alert"


def test_naive_timestamps_are_treated_as_utc(db: Database) -> None:
    ev = make_event(datetime(2026, 1, 5, 10, 0))
    db.record_event(ev, None)
    assert db.list_events()[0]["timestamp"] == "2026-01-05T10:00:00.000000+00:00"


def test_prune_events(db: Database) -> None:
    for i in range(10):
        db.record_event(make_event(T0 + timedelta(hours=i)), None)
    assert db.prune_events(T0 + timedelta(hours=4)) == 4
    remaining = db.list_events(limit=100)
    assert len(remaining) == 6
    assert min(datetime.fromisoformat(e["timestamp"]) for e in remaining) == T0 + timedelta(hours=4)
    assert db.prune_events(T0) == 0


# --- alerts ---------------------------------------------------------------------------------


def test_alerts_roundtrip_filter_and_ack(db: Database) -> None:
    a1 = make_alert(
        created_at=T0, severity=Severity.MEDIUM, verdict=Verdict.ALERT, actions_taken=[]
    )
    a2 = make_alert(created_at=T0 + timedelta(minutes=1), severity=Severity.CRITICAL)
    db.add_alert(a1)
    db.add_alert(a2)
    alerts = db.list_alerts()
    assert alerts == [a2, a1]
    assert db.list_alerts(severity=Severity.CRITICAL) == [a2]
    assert db.list_alerts(severity=Severity.LOW) == []
    assert db.acknowledge_alert(a1.alert_id) is True
    assert db.acknowledge_alert(a1.alert_id) is False
    assert db.acknowledge_alert("unknown") is False
    assert db.list_alerts(unacknowledged_only=True) == [a2]
    acked = db.get_alert(a1.alert_id)
    assert acked is not None and acked.acknowledged
    assert db.list_alerts(limit=1) == [a2]


def test_find_recent_alert(db: Database) -> None:
    alert = make_alert(created_at=T0)
    db.add_alert(alert)
    since = T0 - timedelta(seconds=60)
    found = db.find_recent_alert("aaaaaaaaaaaa", "203.0.113.7", AttackType.DATA_EXFILTRATION, since)
    assert found == alert
    assert db.find_recent_alert("aaaaaaaaaaaa", "203.0.113.7", AttackType.RANSOMWARE, since) is None
    assert (
        db.find_recent_alert(
            "aaaaaaaaaaaa", "203.0.113.7", AttackType.DATA_EXFILTRATION, T0 + timedelta(seconds=1)
        )
        is None
    )


# --- bans -----------------------------------------------------------------------------------


def test_ban_expiry_with_explicit_now(db: Database) -> None:
    ban = Ban(
        kind=BanKind.IP,
        value="198.51.100.9",
        reason="test",
        created_at=T0,
        expires_at=T0 + timedelta(hours=1),
    )
    db.add_ban(ban)
    assert db.active_ban(BanKind.IP, "198.51.100.9", now=T0 + timedelta(minutes=30)) == ban
    assert db.active_ban(BanKind.IP, "198.51.100.9", now=T0 + timedelta(hours=1)) is None
    assert db.active_ban(BanKind.IP, "198.51.100.9", now=T0 + timedelta(hours=2)) is None
    assert db.active_ban(BanKind.PRINCIPAL, "198.51.100.9", now=T0) is None
    assert db.active_ban(BanKind.IP, "198.51.100.10", now=T0) is None
    assert db.list_bans(active_only=True, now=T0) == [ban]
    assert db.list_bans(active_only=True, now=T0 + timedelta(hours=2)) == []
    assert db.list_bans(active_only=False) == [ban]


def test_permanent_ban_wins_and_lift(db: Database) -> None:
    temp = Ban(kind=BanKind.PRINCIPAL, value="p", reason="t", expires_at=utcnow() + timedelta(1))
    perm = Ban(kind=BanKind.PRINCIPAL, value="p", reason="perm")
    db.add_ban(temp)
    db.add_ban(perm)
    far_future = utcnow() + timedelta(days=3650)
    assert db.active_ban(BanKind.PRINCIPAL, "p", now=far_future) == perm
    assert db.active_ban(BanKind.PRINCIPAL, "p") == perm
    assert db.lift_ban(perm.ban_id) is True
    assert db.lift_ban(perm.ban_id) is False
    assert db.lift_ban("nope") is False
    assert db.active_ban(BanKind.PRINCIPAL, "p") == temp
    assert db.lift_ban(temp.ban_id) is True
    assert db.active_ban(BanKind.PRINCIPAL, "p") is None
    assert db.list_bans() == []
    assert len(db.list_bans(active_only=False)) == 2


# --- lockdown -------------------------------------------------------------------------------


def test_lockdown(db: Database) -> None:
    assert db.is_bucket_locked("photos") is False
    db.lock_bucket("photos", "ransomware")
    db.lock_bucket("photos", "ransomware again")  # idempotent
    assert db.is_bucket_locked("photos") is True
    assert db.is_bucket_locked("docs") is False
    lockdowns = db.list_lockdowns()
    assert len(lockdowns) == 1
    assert lockdowns[0]["bucket"] == "photos"
    assert lockdowns[0]["reason"] == "ransomware again"
    datetime.fromisoformat(lockdowns[0]["locked_at"])
    assert db.unlock_bucket("photos") is True
    assert db.unlock_bucket("photos") is False
    assert db.is_bucket_locked("photos") is False
    assert db.list_lockdowns() == []


# --- stats ----------------------------------------------------------------------------------


def test_stats_structure_and_hourly_timeline(db: Database) -> None:
    base = T0.replace(minute=0)
    plan = [
        (base + timedelta(minutes=5), Verdict.ALLOW, AttackType.NORMAL),
        (base + timedelta(minutes=50), Verdict.ALERT, AttackType.ENUMERATION),
        # hour +1 has no events -> gap must be filled with zeros
        (base + timedelta(hours=2, minutes=1), Verdict.BLOCK, AttackType.RANSOMWARE),
        (base + timedelta(hours=2, minutes=2), Verdict.BLOCK, AttackType.RANSOMWARE),
        (base + timedelta(hours=2, minutes=3), Verdict.ALLOW, AttackType.NORMAL),
    ]
    for ts, verdict, attack in plan:
        ev = make_event(ts)
        db.record_event(ev, make_detection(ev, verdict, attack))
    db.record_event(make_event(base + timedelta(hours=2, minutes=4)), None)

    db.add_alert(make_alert())
    acked = make_alert()
    db.add_alert(acked)
    db.acknowledge_alert(acked.alert_id)
    db.add_ban(Ban(kind=BanKind.IP, value="203.0.113.7", reason="x"))
    db.add_ban(Ban(kind=BanKind.IP, value="203.0.113.8", reason="x", expires_at=T0))  # expired
    db.lock_bucket("photos", "x")
    rec, _ = db.create_api_key("svc")
    db.create_api_key("svc2")
    db.revoke_api_key(rec.key_id, "x")

    stats = db.stats()
    assert stats["total_events"] == 6
    assert stats["by_verdict"] == {"allow": 2, "alert": 1, "block": 2}
    assert set(stats["by_attack_type"]) == {a.value for a in AttackType}
    assert stats["by_attack_type"]["ransomware"] == 2
    assert stats["by_attack_type"]["enumeration"] == 1
    assert stats["by_attack_type"]["normal"] == 2
    assert stats["by_attack_type"]["brute_force"] == 0
    assert stats["alerts_open"] == 1
    assert stats["active_bans"] == 1
    assert stats["locked_buckets"] == 1
    assert stats["revoked_keys"] == 1

    timeline = stats["timeline"]
    assert [t["bucket_start"] for t in timeline] == [
        (base + timedelta(hours=h)).isoformat() for h in range(3)
    ]
    assert timeline[0] == {"bucket_start": base.isoformat(), "allow": 1, "alert": 1, "block": 0}
    assert timeline[1]["allow"] == timeline[1]["alert"] == timeline[1]["block"] == 0
    assert (timeline[2]["allow"], timeline[2]["alert"], timeline[2]["block"]) == (1, 0, 2)

    # since filters the event counters; the timeline then runs up to the current hour.
    since = base + timedelta(hours=2)
    filtered = db.stats(since=since)
    assert filtered["total_events"] == 4
    assert filtered["by_verdict"] == {"allow": 1, "alert": 0, "block": 2}
    # since is far in the past, so the timeline is capped to the most recent hours.
    assert len(filtered["timeline"]) == MAX_TIMELINE_BUCKETS
    current_hour = utcnow().replace(minute=0, second=0, microsecond=0)
    assert datetime.fromisoformat(filtered["timeline"][-1]["bucket_start"]) >= current_hour


def test_stats_since_timeline_starts_at_since_hour(db: Database) -> None:
    now = utcnow()
    since = now - timedelta(hours=5)
    for minutes in (1, 2):
        ev = make_event(since + timedelta(minutes=minutes))
        db.record_event(ev, make_detection(ev, Verdict.BLOCK, AttackType.MASS_DELETION))
    old = make_event(since - timedelta(hours=1))
    db.record_event(old, make_detection(old))
    stats = db.stats(since=since)
    assert stats["total_events"] == 2
    timeline = stats["timeline"]
    first = datetime.fromisoformat(timeline[0]["bucket_start"])
    assert first == since.replace(minute=0, second=0, microsecond=0)
    assert sum(t["block"] for t in timeline) == 2
    assert sum(t["allow"] for t in timeline) == 0


def test_stats_recent_since_covers_current_hour(db: Database) -> None:
    now = utcnow()
    ev = make_event(now - timedelta(minutes=1))
    db.record_event(ev, make_detection(ev, Verdict.BLOCK, AttackType.BRUTE_FORCE))
    stats = db.stats(since=now - timedelta(hours=3))
    assert 3 <= len(stats["timeline"]) <= 5
    assert sum(t["block"] for t in stats["timeline"]) == 1
    current = now.replace(minute=0, second=0, microsecond=0)
    assert datetime.fromisoformat(stats["timeline"][-1]["bucket_start"]) >= current - timedelta(
        hours=1
    )


def test_stats_empty_database(db: Database) -> None:
    stats = db.stats()
    assert stats["total_events"] == 0
    assert stats["timeline"] == []
    assert stats["by_verdict"] == {"allow": 0, "alert": 0, "block": 0}


# --- concurrency ----------------------------------------------------------------------------


@pytest.mark.parametrize("use_file", [False, True])
def test_concurrent_writers(tmp_path: Path, use_file: bool) -> None:
    db = Database(tmp_path / "c.db" if use_file else ":memory:")
    n_threads, per_thread = 8, 50
    errors: list[BaseException] = []

    def worker(idx: int) -> None:
        try:
            for i in range(per_thread):
                ev = make_event(T0 + timedelta(seconds=i), principal=f"{idx:012x}")
                db.record_event(ev, make_detection(ev))
                if i % 10 == 0:
                    db.add_alert(make_alert(principal=f"{idx:012x}"))
                    db.stats()
                    db.list_events(limit=5)
        except BaseException as exc:  # pragma: no cover - reported below
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert db.stats()["total_events"] == n_threads * per_thread
    assert len(db.list_alerts(limit=1000)) == n_threads * (per_thread // 10)
    db.close()
