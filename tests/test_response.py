from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from jyuneslymer.config import Settings
from jyuneslymer.models import (
    AccessEvent,
    Action,
    Alert,
    AttackType,
    BanKind,
    Detection,
    RuleHit,
    Severity,
    Verdict,
)
from jyuneslymer.persistence import Database
from jyuneslymer.response import NullNotifier, Responder, WebhookNotifier
from jyuneslymer.response.responder import is_local_address

T0 = datetime(2026, 3, 1, 12, 0, tzinfo=UTC)
PUBLIC_IP = "198.51.100.23"


class Clock:
    def __init__(self, start: datetime = T0) -> None:
        self.now = start

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


class RecordingNotifier:
    def __init__(self) -> None:
        self.alerts: list[Alert] = []

    def notify(self, alert: Alert) -> None:
        self.alerts.append(alert)


class ExplodingNotifier:
    def notify(self, alert: Alert) -> None:
        raise RuntimeError("webhook down")


@pytest.fixture
def db() -> Iterator[Database]:
    database = Database(":memory:")
    yield database
    database.close()


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def notifier() -> RecordingNotifier:
    return RecordingNotifier()


def make_settings(**kw: object) -> Settings:
    kw.setdefault("webhook_url", None)
    return Settings(_env_file=None, **kw)  # type: ignore[call-arg]


@pytest.fixture
def responder(db: Database, clock: Clock, notifier: RecordingNotifier) -> Responder:
    return Responder(db, make_settings(), notifier, clock=clock)


def event(
    principal: str, ip: str = PUBLIC_IP, bucket: str = "finance", **kw: object
) -> AccessEvent:
    return AccessEvent(
        timestamp=T0,
        principal=principal,
        source_ip=ip,
        action=kw.pop("action", Action.READ),  # type: ignore[arg-type]
        bucket=bucket,
        object_key="report.xlsx",
        **kw,  # type: ignore[arg-type]
    )


def detection(
    ev: AccessEvent,
    verdict: Verdict,
    attack: AttackType = AttackType.NORMAL,
    score: float = 10.0,
    rule_hits: list[RuleHit] | None = None,
) -> Detection:
    return Detection(
        event_id=ev.event_id,
        risk_score=score,
        verdict=verdict,
        attack_type=attack,
        reasons=[f"{attack.value} detected"],
        rule_hits=rule_hits or [],
    )


# --- ALLOW / ALERT --------------------------------------------------------------------------


def test_allow_does_nothing(
    responder: Responder, db: Database, notifier: RecordingNotifier
) -> None:
    ev = event("abcdefabcdef")
    assert responder.respond(ev, detection(ev, Verdict.ALLOW)) is None
    assert db.list_alerts() == []
    assert db.list_bans() == []
    assert notifier.alerts == []


def test_alert_creates_alert_without_actions(
    responder: Responder, db: Database, notifier: RecordingNotifier
) -> None:
    ev = event("abcdefabcdef")
    alert = responder.respond(ev, detection(ev, Verdict.ALERT, AttackType.ENUMERATION, 62.0))
    assert alert is not None
    assert alert.actions_taken == []
    assert alert.severity == Severity.MEDIUM
    assert alert.verdict == Verdict.ALERT
    assert alert.event_id == ev.event_id
    assert alert.bucket == "finance"
    assert alert.reasons == ["enumeration detected"]
    assert db.list_alerts() == [alert]
    assert db.list_bans() == []
    assert notifier.alerts == [alert]


def test_alert_severity_raised_by_rule_hits(responder: Responder) -> None:
    ev = event("abcdefabcdef")
    hit = RuleHit(
        rule_id="R1",
        description="x",
        severity=Severity.CRITICAL,
        attack_type=AttackType.BRUTE_FORCE,
    )
    alert = responder.respond(
        ev, detection(ev, Verdict.ALERT, AttackType.BRUTE_FORCE, 55.0, rule_hits=[hit])
    )
    assert alert is not None
    assert alert.severity == Severity.CRITICAL


def test_alert_dedup_within_60_seconds(
    responder: Responder, db: Database, clock: Clock, notifier: RecordingNotifier
) -> None:
    ev = event("abcdefabcdef")
    first = responder.respond(ev, detection(ev, Verdict.ALERT, AttackType.ENUMERATION, 60))
    assert first is not None
    for _ in range(5):
        clock.advance(10)
        ev2 = event("abcdefabcdef")
        assert responder.respond(ev2, detection(ev2, Verdict.ALERT, AttackType.ENUMERATION)) is None
    # A different attack type, IP or principal is not a duplicate.
    ev3 = event("abcdefabcdef")
    assert responder.respond(ev3, detection(ev3, Verdict.ALERT, AttackType.BRUTE_FORCE)) is not None
    ev4 = event("abcdefabcdef", ip="198.51.100.99")
    assert responder.respond(ev4, detection(ev4, Verdict.ALERT, AttackType.ENUMERATION)) is not None
    # After the window, a new alert is raised again.
    clock.advance(61)
    ev5 = event("abcdefabcdef")
    assert responder.respond(ev5, detection(ev5, Verdict.ALERT, AttackType.ENUMERATION)) is not None
    assert len(db.list_alerts()) == 4
    assert len(notifier.alerts) == 4


# --- BLOCK ----------------------------------------------------------------------------------


def test_block_exfiltration_bans_and_revokes(
    responder: Responder, db: Database, notifier: RecordingNotifier, clock: Clock
) -> None:
    key, _ = db.create_api_key("analytics")
    ev = event(key.key_id)
    alert = responder.respond(ev, detection(ev, Verdict.BLOCK, AttackType.DATA_EXFILTRATION, 82))
    assert alert is not None
    assert alert.severity == Severity.HIGH
    assert alert.actions_taken == [
        f"banned IP {PUBLIC_IP} for 3600s",
        f"banned principal {key.key_id} for 3600s",
        f"revoked API key {key.key_id}",
    ]
    ip_ban = db.active_ban(BanKind.IP, PUBLIC_IP, now=clock.now)
    assert ip_ban is not None
    assert ip_ban.expires_at == clock.now + timedelta(seconds=3600)
    assert db.active_ban(BanKind.PRINCIPAL, key.key_id, now=clock.now) is not None
    revoked = db.get_api_key(key.key_id)
    assert revoked is not None and revoked.revoked
    assert "data_exfiltration" in (revoked.revoked_reason or "")
    assert db.is_bucket_locked("finance") is False  # not destructive
    assert notifier.alerts == [alert]


@pytest.mark.parametrize("attack", [AttackType.RANSOMWARE, AttackType.MASS_DELETION])
def test_block_destructive_attack_locks_bucket(
    responder: Responder, db: Database, attack: AttackType
) -> None:
    key, _ = db.create_api_key("writer")
    ev = event(key.key_id, action=Action.WRITE)
    alert = responder.respond(ev, detection(ev, Verdict.BLOCK, attack, 96))
    assert alert is not None
    assert alert.severity == Severity.CRITICAL
    assert "locked bucket finance (read-only)" in alert.actions_taken
    assert f"revoked API key {key.key_id}" in alert.actions_taken
    assert db.is_bucket_locked("finance")


def test_block_credential_misuse_revokes_but_no_lock(responder: Responder, db: Database) -> None:
    key, _ = db.create_api_key("svc")
    ev = event(key.key_id)
    alert = responder.respond(ev, detection(ev, Verdict.BLOCK, AttackType.CREDENTIAL_MISUSE, 85))
    assert alert is not None
    assert f"revoked API key {key.key_id}" in alert.actions_taken
    assert db.is_bucket_locked("finance") is False


@pytest.mark.parametrize("attack", [AttackType.BRUTE_FORCE, AttackType.ENUMERATION])
def test_block_non_compromise_attack_does_not_revoke(
    responder: Responder, db: Database, attack: AttackType
) -> None:
    key, _ = db.create_api_key("svc")
    ev = event(key.key_id)
    alert = responder.respond(ev, detection(ev, Verdict.BLOCK, attack, 81))
    assert alert is not None
    assert alert.severity == Severity.HIGH
    assert not any("revoked" in a for a in alert.actions_taken)
    assert len(alert.actions_taken) == 2
    assert db.get_api_key(key.key_id).revoked is False  # type: ignore[union-attr]
    assert db.is_bucket_locked("finance") is False


def test_block_severity_is_at_least_high(responder: Responder) -> None:
    ev = event("anonymous")
    alert = responder.respond(ev, detection(ev, Verdict.BLOCK, AttackType.BRUTE_FORCE, 30))
    assert alert is not None
    assert alert.severity == Severity.HIGH


def test_block_anonymous_bans_only_ip(responder: Responder, db: Database) -> None:
    ev = event("anonymous", action=Action.AUTH, bucket="")
    alert = responder.respond(ev, detection(ev, Verdict.BLOCK, AttackType.BRUTE_FORCE, 90))
    assert alert is not None
    assert alert.actions_taken == [f"banned IP {PUBLIC_IP} for 3600s"]
    assert db.active_ban(BanKind.PRINCIPAL, "anonymous") is None
    assert responder.check_access("anonymous", PUBLIC_IP) is not None


@pytest.mark.parametrize("attack", [AttackType.BRUTE_FORCE, AttackType.CREDENTIAL_MISUSE])
def test_failed_auth_never_bans_or_revokes_claimed_key(
    responder: Responder, db: Database, attack: AttackType
) -> None:
    # An attacker who knows a victim's key id (not secret) sends wrong secrets: only the
    # attacker's IP is banned; the victim's key keeps working.
    record, _ = db.create_api_key("victim")
    ev = event(record.key_id, action=Action.AUTH, success=False, bucket="")
    alert = responder.respond(ev, detection(ev, Verdict.BLOCK, attack, 95))
    assert alert is not None
    assert alert.actions_taken == [f"banned IP {PUBLIC_IP} for 3600s"]
    assert db.active_ban(BanKind.PRINCIPAL, record.key_id) is None
    victim = db.get_api_key(record.key_id)
    assert victim is not None and not victim.revoked
    assert responder.check_access(record.key_id, "203.0.113.50") is None


@pytest.mark.parametrize(
    "ip", ["127.0.0.1", "::1", "0.0.0.0", "::", "::ffff:127.0.0.1", "127.8.9.1"]
)
def test_no_ip_ban_for_loopback(responder: Responder, db: Database, ip: str) -> None:
    key, _ = db.create_api_key("svc")
    ev = event(key.key_id, ip=ip)
    alert = responder.respond(ev, detection(ev, Verdict.BLOCK, AttackType.BRUTE_FORCE, 90))
    assert alert is not None
    assert alert.actions_taken == [f"banned principal {key.key_id} for 3600s"]
    assert db.active_ban(BanKind.IP, ip) is None


def test_is_local_address() -> None:
    assert is_local_address("127.0.0.1")
    assert is_local_address(" ::1 ")
    assert not is_local_address("10.0.0.1")
    assert not is_local_address("203.0.113.5")
    assert not is_local_address("testclient")


def test_permanent_ban_when_ttl_zero(db: Database, clock: Clock) -> None:
    responder = Responder(db, make_settings(ban_ttl_seconds=0), NullNotifier(), clock=clock)
    ev = event("anonymous")
    alert = responder.respond(ev, detection(ev, Verdict.BLOCK, AttackType.BRUTE_FORCE, 90))
    assert alert is not None
    assert alert.actions_taken == [f"banned IP {PUBLIC_IP} permanently"]
    ban = db.active_ban(BanKind.IP, PUBLIC_IP, now=clock.now + timedelta(days=3650))
    assert ban is not None and ban.expires_at is None


def test_settings_disable_revoke_and_lock(db: Database, clock: Clock) -> None:
    settings = make_settings(revoke_keys_on_block=False, lock_bucket_on_destructive_attack=False)
    responder = Responder(db, settings, NullNotifier(), clock=clock)
    key, _ = db.create_api_key("svc")
    ev = event(key.key_id)
    alert = responder.respond(ev, detection(ev, Verdict.BLOCK, AttackType.RANSOMWARE, 99))
    assert alert is not None
    assert len(alert.actions_taken) == 2
    assert db.get_api_key(key.key_id).revoked is False  # type: ignore[union-attr]
    assert db.is_bucket_locked("finance") is False


def test_block_with_unknown_principal_does_not_revoke(responder: Responder, db: Database) -> None:
    ev = event("ffffffffffff")
    alert = responder.respond(ev, detection(ev, Verdict.BLOCK, AttackType.DATA_EXFILTRATION, 90))
    assert alert is not None
    assert not any("revoked" in a for a in alert.actions_taken)


def test_repeated_block_does_not_duplicate_actions(
    responder: Responder, db: Database, clock: Clock, notifier: RecordingNotifier
) -> None:
    key, _ = db.create_api_key("svc")
    ev = event(key.key_id, action=Action.DELETE)
    first = responder.respond(ev, detection(ev, Verdict.BLOCK, AttackType.MASS_DELETION, 95))
    assert first is not None
    assert len(first.actions_taken) == 4
    clock.advance(5)
    ev2 = event(key.key_id, action=Action.DELETE)
    assert responder.respond(ev2, detection(ev2, Verdict.BLOCK, AttackType.MASS_DELETION)) is None
    assert len(db.list_bans(active_only=False)) == 2
    assert len(db.list_alerts()) == 1
    assert len(notifier.alerts) == 1
    # An ALERT shortly after a BLOCK for the same triple is also suppressed.
    ev3 = event(key.key_id, action=Action.DELETE)
    assert responder.respond(ev3, detection(ev3, Verdict.ALERT, AttackType.MASS_DELETION)) is None


def test_block_after_alert_escalates(responder: Responder, db: Database, clock: Clock) -> None:
    ev = event("anonymous", ip="127.0.0.1")
    assert responder.respond(ev, detection(ev, Verdict.ALERT, AttackType.BRUTE_FORCE, 60))
    clock.advance(1)
    # Loopback + anonymous: no action can be taken, but the escalation is still recorded.
    escalated = responder.respond(ev, detection(ev, Verdict.BLOCK, AttackType.BRUTE_FORCE, 90))
    assert escalated is not None
    assert escalated.actions_taken == []
    clock.advance(1)
    assert responder.respond(ev, detection(ev, Verdict.BLOCK, AttackType.BRUTE_FORCE, 90)) is None
    assert len(db.list_alerts()) == 2


def test_check_access_and_ban_expiry(responder: Responder, db: Database, clock: Clock) -> None:
    key, _ = db.create_api_key("svc")
    assert responder.check_access(key.key_id, PUBLIC_IP) is None
    ev = event(key.key_id)
    responder.respond(ev, detection(ev, Verdict.BLOCK, AttackType.ENUMERATION, 85))
    principal_ban = responder.check_access(key.key_id, "203.0.113.200")
    assert principal_ban is not None and principal_ban.kind == BanKind.PRINCIPAL
    ip_ban = responder.check_access("anonymous", PUBLIC_IP)
    assert ip_ban is not None and ip_ban.kind == BanKind.IP
    assert responder.check_access("bbbbbbbbbbbb", "203.0.113.200") is None
    clock.advance(3601)
    assert responder.check_access(key.key_id, PUBLIC_IP) is None
    # lifting works too
    clock.now = T0
    assert db.lift_ban(principal_ban.ban_id)
    assert responder.check_access(key.key_id, "203.0.113.200") is None


# --- failure isolation ----------------------------------------------------------------------


def test_notifier_exception_is_swallowed(db: Database, clock: Clock) -> None:
    responder = Responder(db, make_settings(), ExplodingNotifier(), clock=clock)
    ev = event("anonymous")
    alert = responder.respond(ev, detection(ev, Verdict.BLOCK, AttackType.BRUTE_FORCE, 90))
    assert alert is not None
    assert db.list_alerts() == [alert]


def test_failed_action_does_not_stop_others(
    db: Database, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    responder = Responder(db, make_settings(), NullNotifier(), clock=clock)
    key, _ = db.create_api_key("svc")

    def boom(*args: object, **kwargs: object) -> bool:
        raise RuntimeError("db hiccup")

    monkeypatch.setattr(db, "revoke_api_key", boom)
    ev = event(key.key_id, action=Action.WRITE)
    alert = responder.respond(ev, detection(ev, Verdict.BLOCK, AttackType.RANSOMWARE, 99))
    assert alert is not None
    assert "key revocation failed" in alert.actions_taken
    assert "locked bucket finance (read-only)" in alert.actions_taken
    assert db.is_bucket_locked("finance")


def test_default_notifier_from_settings(db: Database) -> None:
    responder = Responder(db, make_settings())
    assert isinstance(responder.notifier, NullNotifier)
    responder.close()
    responder = Responder(db, make_settings(webhook_url="https://hooks.example.test/T0/secret"))
    assert isinstance(responder.notifier, WebhookNotifier)
    responder.close()


def test_concurrent_blocks_create_single_ban(db: Database, clock: Clock) -> None:
    responder = Responder(db, make_settings(), NullNotifier(), clock=clock)
    barrier = threading.Barrier(8)

    def worker() -> None:
        barrier.wait()
        ev = event("anonymous")
        responder.respond(ev, detection(ev, Verdict.BLOCK, AttackType.BRUTE_FORCE, 90))

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(db.list_bans(active_only=False)) == 1
    assert len(db.list_alerts()) == 1


# --- WebhookNotifier ------------------------------------------------------------------------


def make_alert() -> Alert:
    return Alert(
        event_id="e1",
        principal="abcdefabcdef",
        source_ip=PUBLIC_IP,
        attack_type=AttackType.RANSOMWARE,
        severity=Severity.CRITICAL,
        risk_score=97.5,
        verdict=Verdict.BLOCK,
        actions_taken=["locked bucket finance (read-only)"],
    )


def test_webhook_notifier_posts_json() -> None:
    received: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "POST"
        assert str(request.url) == "https://hooks.example.test/T0/secret"
        received.append(json.loads(request.content))
        return httpx.Response(200)

    notifier = WebhookNotifier(
        "https://hooks.example.test/T0/secret", transport=httpx.MockTransport(handler)
    )
    alert = make_alert()
    notifier.notify(alert)
    notifier.notify(make_alert())
    notifier.close()
    assert len(received) == 2
    assert received[0]["alert_id"] == alert.alert_id
    assert received[0]["attack_type"] == "ransomware"
    assert received[0]["severity"] == "critical"
    assert notifier.sent == 2
    # notify after close is a silent no-op
    notifier.notify(make_alert())
    notifier.close()


def test_webhook_notifier_never_raises_on_errors(caplog: pytest.LogCaptureFixture) -> None:
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            raise httpx.ConnectTimeout("timeout")
        return httpx.Response(500)

    notifier = WebhookNotifier(
        "https://hooks.example.test/T0/very-secret-token",
        transport=httpx.MockTransport(handler),
    )
    notifier.notify(make_alert())
    notifier.notify(make_alert())
    notifier.close()
    assert notifier.failed == 2
    assert notifier.sent == 0
    assert "very-secret-token" not in caplog.text


def test_webhook_notifier_drops_when_queue_full() -> None:
    gate = threading.Event()

    def handler(request: httpx.Request) -> httpx.Response:
        gate.wait(5)
        return httpx.Response(204)

    notifier = WebhookNotifier(
        "http://siem.example.test/ingest", max_queue=2, transport=httpx.MockTransport(handler)
    )
    for _ in range(10):
        notifier.notify(make_alert())  # must never block or raise
    assert notifier.dropped >= 7
    gate.set()
    notifier.close()
    assert notifier.sent + notifier.dropped == 10


@pytest.mark.parametrize("url", ["", "ftp://x/y", "file:///etc/passwd", "hooks.example.test/x"])
def test_webhook_notifier_rejects_bad_urls(url: str) -> None:
    with pytest.raises(ValueError):
        WebhookNotifier(url)


def test_null_notifier() -> None:
    NullNotifier().notify(make_alert())


def test_destructive_label_on_a_read_does_not_lock_bucket(
    responder: Responder, db: Database
) -> None:
    # The classifier alone calls a READ "ransomware": contain the key, keep the bucket usable.
    key, _ = db.create_api_key("reader")
    ev = event(key.key_id, action=Action.READ)
    alert = responder.respond(ev, detection(ev, Verdict.BLOCK, AttackType.RANSOMWARE, 97))
    assert alert is not None
    assert f"revoked API key {key.key_id}" in alert.actions_taken
    assert db.is_bucket_locked("finance") is False


def test_destructive_rule_on_a_read_locks_bucket(responder: Responder, db: Database) -> None:
    key, _ = db.create_api_key("reader")
    ev = event(key.key_id, action=Action.READ)
    hit = RuleHit(
        rule_id="RAN-002",
        description="overwrites with ciphertext",
        severity=Severity.CRITICAL,
        attack_type=AttackType.RANSOMWARE,
    )
    det = detection(ev, Verdict.BLOCK, AttackType.RANSOMWARE, 97, rule_hits=[hit])
    alert = responder.respond(ev, det)
    assert alert is not None
    assert "locked bucket finance (read-only)" in alert.actions_taken
    assert db.is_bucket_locked("finance")
