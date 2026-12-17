"""Tests for the FastAPI security gateway, the admin API and the dashboard."""

from __future__ import annotations

import os
import shutil
import warnings
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    from fastapi.testclient import TestClient

from jyuneslymer.api import create_app
from jyuneslymer.api.gateway import META_PLAINTEXT_SIZE
from jyuneslymer.api.security import API_CSP, DASHBOARD_CSP
from jyuneslymer.api.services import Services
from jyuneslymer.config import Settings
from jyuneslymer.crypto import shannon_entropy
from jyuneslymer.detection import train_models

ADMIN_TOKEN = "test-admin-token-0123456789"
ADMIN = {"X-Admin-Token": ADMIN_TOKEN}
HOME_IP = "198.51.100.10"

pytestmark = pytest.mark.filterwarnings("ignore::DeprecationWarning")


# ------------------------------------------------------------------------------ fixtures
def _settings(data_dir: Path, **overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "data_dir": data_dir,
        "auto_train": False,
        "admin_token": ADMIN_TOKEN,
        "trust_proxy_headers": True,
        "webhook_url": None,
        "master_key": None,
        "allowed_origins": [],
        "model_dir": None,
        "local_storage_root": None,
        "storage_backend": "local",
    }
    values.update(overrides)
    return Settings(**values)


@pytest.fixture
def make_client(tmp_path: Path) -> Iterator[Callable[..., TestClient]]:
    clients: list[TestClient] = []

    def factory(**overrides: Any) -> TestClient:
        data_dir = overrides.pop("data_dir", tmp_path / f"data{len(clients)}")
        client = TestClient(create_app(_settings(data_dir, **overrides)))
        client.__enter__()
        clients.append(client)
        return client

    yield factory
    for c in clients:
        c.__exit__(None, None, None)


@pytest.fixture
def client(make_client: Callable[..., TestClient]) -> TestClient:
    return make_client()


def services(client: TestClient) -> Services:
    svc = client.app.state.services
    assert svc is not None
    return svc


def new_key(client: TestClient, name: str = "alice", buckets: list[str] | None = None) -> str:
    body: dict[str, Any] = {"name": name}
    if buckets is not None:
        body["allowed_buckets"] = buckets
    resp = client.post("/admin/keys", json=body, headers=ADMIN)
    assert resp.status_code == 201, resp.text
    return resp.json()["api_key"]


def hdr(
    api_key: str | None = None, ip: str = HOME_IP, country: str = "TR", bearer: bool = False
) -> dict[str, str]:
    h = {"X-Forwarded-For": ip, "X-Geo-Country": country, "User-Agent": "pytest-client/1.0"}
    if api_key is not None:
        if bearer:
            h["Authorization"] = f"Bearer {api_key}"
        else:
            h["X-API-Key"] = api_key
    return h


def obj(bucket: str, key: str) -> str:
    return f"/v1/buckets/{bucket}/objects/{key}"


def text_body(i: int, size: int = 2000) -> bytes:
    line = f"Quarterly report line {i}: revenue, costs and notes for the finance team.\n"
    return (line * (size // len(line) + 1)).encode()[:size]


def setup_bucket(
    client: TestClient, key: str, bucket: str = "finance", n: int = 0, ip: str = HOME_IP
) -> None:
    assert client.put(f"/v1/buckets/{bucket}", headers=hdr(key, ip)).status_code == 201
    for i in range(n):
        r = client.put(obj(bucket, f"doc-{i}.txt"), content=text_body(i), headers=hdr(key, ip))
        assert r.status_code == 201, r.text


# ------------------------------------------------------------------------------ basics
def test_healthz(client: TestClient) -> None:
    resp = client.get("/healthz")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok", "models_ready": False, "storage": "local"}


def test_crud_round_trip_with_encryption_at_rest(client: TestClient) -> None:
    key = new_key(client)
    assert client.put("/v1/buckets/finance", headers=hdr(key)).json() == {"bucket": "finance"}
    plaintext = b"TOP SECRET payroll data: alice=100, bob=200\n" * 50

    resp = client.put(obj("finance", "hr/payroll.csv"), content=plaintext, headers=hdr(key))
    assert resp.status_code == 201
    assert resp.json() == {"bucket": "finance", "key": "hr/payroll.csv", "size": len(plaintext)}

    resp = client.get(obj("finance", "hr/payroll.csv"), headers=hdr(key, bearer=True))
    assert resp.status_code == 200
    assert resp.content == plaintext
    assert resp.headers["content-type"] == "application/octet-stream"

    # On disk there is only ciphertext.
    root = services(client).settings.resolved_local_storage_root
    stored = (root / "finance" / "hr" / "payroll.csv").read_bytes()
    assert stored != plaintext
    assert b"payroll" not in stored and b"alice" not in stored
    assert len(stored) > len(plaintext)
    assert shannon_entropy(stored) > 7.5

    info = services(client).storage.head_object("finance", "hr/payroll.csv")
    assert info.metadata[META_PLAINTEXT_SIZE] == str(len(plaintext))

    listing = client.get("/v1/buckets/finance/objects", headers=hdr(key)).json()
    assert [(o["key"], o["size"]) for o in listing["objects"]] == [
        ("hr/payroll.csv", len(plaintext))
    ]
    assert client.get("/v1/buckets/finance/objects?prefix=zzz", headers=hdr(key)).json() == {
        "objects": [],
        "is_truncated": False,
        "next_start_after": None,
    }

    assert client.delete(obj("finance", "hr/payroll.csv"), headers=hdr(key)).status_code == 204
    resp = client.get(obj("finance", "hr/payroll.csv"), headers=hdr(key))
    assert resp.status_code == 404
    assert resp.json() == {"error": "not found"}
    assert client.delete(obj("finance", "hr/payroll.csv"), headers=hdr(key)).status_code == 404


def test_events_are_recorded_with_detection(client: TestClient) -> None:
    key = new_key(client)
    setup_bucket(client, key, n=1)
    client.get(obj("finance", "doc-0.txt"), headers=hdr(key))
    events = client.get("/admin/events?limit=10", headers=ADMIN).json()["events"]
    latest = events[0]
    assert latest["action"] == "read"
    assert latest["source_ip"] == HOME_IP
    assert latest["country"] == "TR"
    assert latest["user_agent"] == "pytest-client/1.0"
    assert latest["bytes_transferred"] == len(text_body(0))
    assert latest["verdict"] == "allow"
    writes = [e for e in events if e["action"] == "write" and e["object_key"] == "doc-0.txt"]
    assert writes and 3.0 < writes[0]["payload_entropy"] < 6.0


def test_swapped_ciphertext_is_rejected(client: TestClient) -> None:
    key = new_key(client)
    setup_bucket(client, key)
    client.put(obj("finance", "a.txt"), content=b"content of a" * 10, headers=hdr(key))
    client.put(obj("finance", "b.txt"), content=b"content of b" * 10, headers=hdr(key))
    root = services(client).settings.resolved_local_storage_root
    shutil.copyfile(root / "finance" / "a.txt", root / "finance" / "b.txt")
    resp = client.get(obj("finance", "b.txt"), headers=hdr(key))
    assert resp.status_code == 500
    assert resp.json() == {"error": "internal server error"}


def test_missing_object_and_bucket(client: TestClient) -> None:
    key = new_key(client)
    assert client.get(obj("nobucket", "x"), headers=hdr(key)).status_code == 404
    assert client.put(obj("nobucket", "x"), content=b"x", headers=hdr(key)).status_code == 404
    assert client.get("/v1/buckets/nobucket/objects", headers=hdr(key)).status_code == 404
    events = client.get("/admin/events", headers=ADMIN).json()["events"]
    assert all(not e["success"] for e in events[:3])


# ------------------------------------------------------------------------------ auth
def test_authentication_failures_return_401_and_are_recorded(client: TestClient) -> None:
    key = new_key(client)
    key_id = key.split("_")[1]
    setup_bucket(client, key)
    url = "/v1/buckets/finance/objects"
    cases = [
        {},
        {"X-API-Key": "garbage"},
        {"Authorization": "Basic Zm9vOmJhcg=="},
        {"Authorization": f"Bearer jym_{key_id}_{'A' * 43}"},  # right id, wrong secret
    ]
    for i, extra in enumerate(cases):
        # Different source IPs so the failures do not add up to brute force.
        headers = {**hdr(ip=f"198.51.100.{100 + i}"), **extra}
        resp = client.get(url, headers=headers)
        assert resp.status_code == 401, extra
        assert resp.json() == {"error": "authentication required"}

    events = client.get("/admin/events?limit=4", headers=ADMIN).json()["events"]
    assert {e["action"] for e in events} == {"auth"}
    assert all(e["success"] is False for e in events)
    assert events[0]["principal"] == key_id  # parsed key id
    assert events[-1]["principal"] == "anonymous"


def test_revoked_key_is_rejected(client: TestClient) -> None:
    key = new_key(client)
    key_id = key.split("_")[1]
    setup_bucket(client, key)
    assert client.delete(f"/admin/keys/{key_id}", headers=ADMIN).status_code == 200
    resp = client.get("/v1/buckets/finance/objects", headers=hdr(key))
    assert resp.status_code == 401
    keys = client.get("/admin/keys", headers=ADMIN).json()["keys"]
    assert keys[0]["revoked"] is True


def test_bucket_allow_list(client: TestClient) -> None:
    owner = new_key(client, "owner")
    setup_bucket(client, owner, "finance")
    setup_bucket(client, owner, "public")
    limited = new_key(client, "limited", buckets=["public"])
    assert (
        client.get("/v1/buckets/public/objects", headers=hdr(limited, "198.51.100.20")).status_code
        == 200
    )
    resp = client.get("/v1/buckets/finance/objects", headers=hdr(limited, "198.51.100.20"))
    assert resp.status_code == 403
    assert resp.json() == {"error": "access to bucket denied"}
    events = client.get("/admin/events?limit=1", headers=ADMIN).json()["events"]
    assert events[0]["success"] is False and events[0]["bucket"] == "finance"


@pytest.mark.parametrize(
    "path",
    [
        "/v1/buckets/finance/objects/%2E%2E/%2E%2E/etc/passwd",
        "/v1/buckets/finance/objects/a/%2e%2e/b",
        "/v1/buckets/finance/objects/a%00b",
        "/v1/buckets/finance/objects/a%5Cb",
        "/v1/buckets/finance/objects/a//b",
        "/v1/buckets/Finance/objects/x",
        "/v1/buckets/a..b/objects/x",
    ],
)
def test_invalid_names_are_rejected(client: TestClient, path: str) -> None:
    key = new_key(client)
    setup_bucket(client, key)
    for method in ("PUT", "GET", "DELETE"):
        resp = client.request(method, path, content=b"x", headers=hdr(key))
        assert resp.status_code == 400, (method, path)
        assert resp.json() == {"error": "invalid bucket or object name"}
    root = services(client).settings.resolved_local_storage_root
    assert not (root.parent / "etc").exists()
    assert list((root / "finance").iterdir()) == []


def test_object_size_limit(make_client: Callable[..., TestClient]) -> None:
    client = make_client(max_object_size=1024)
    key = new_key(client)
    setup_bucket(client, key)
    assert (
        client.put(obj("finance", "ok"), content=b"x" * 1024, headers=hdr(key)).status_code == 201
    )
    resp = client.put(obj("finance", "big"), content=b"x" * 1025, headers=hdr(key))
    assert resp.status_code == 413
    assert resp.json() == {"error": "object too large"}

    def chunks() -> Iterator[bytes]:  # streamed upload without Content-Length
        for _ in range(4):
            yield b"y" * 400

    resp = client.put(obj("finance", "stream"), content=chunks(), headers=hdr(key))
    assert resp.status_code == 413
    resp = client.get(obj("finance", "big"), headers=hdr(key))
    assert resp.status_code == 404


def test_proxy_headers_ignored_unless_trusted(make_client: Callable[..., TestClient]) -> None:
    client = make_client(trust_proxy_headers=False)
    key = new_key(client)
    client.put("/v1/buckets/finance", headers=hdr(key, ip="203.0.113.9", country="US"))
    event = client.get("/admin/events?limit=1", headers=ADMIN).json()["events"][0]
    assert event["source_ip"] == "testclient"
    assert event["country"] is None


def test_engine_failure_fails_closed(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    key = new_key(client)
    setup_bucket(client, key)

    def boom(_: Any) -> Any:
        raise RuntimeError("model exploded")

    monkeypatch.setattr(services(client).engine, "evaluate", boom)
    resp = client.put(obj("finance", "x.txt"), content=b"hello", headers=hdr(key))
    assert resp.status_code == 503
    assert "model" not in resp.text
    root = services(client).settings.resolved_local_storage_root
    assert not (root / "finance" / "x.txt").exists()


# ------------------------------------------------------------------------------ attacks
def _assert_blocked(resp: Any) -> None:
    assert resp.status_code == 403
    body = resp.json()
    assert set(body) == {"error", "event_id"}
    assert body["error"] == "request blocked by security policy"


def test_brute_force_gets_blocked_and_banned(client: TestClient) -> None:
    key = new_key(client)
    setup_bucket(client, key)
    attacker = "203.0.113.66"
    statuses = []
    for i in range(40):
        guess = f"jym_{i:012x}_{'B' * 43}" if i % 2 else f"not-a-key-{i}"
        resp = client.get("/v1/buckets/finance/objects", headers=hdr(guess, attacker, "RU"))
        statuses.append(resp.status_code)
        if resp.status_code == 403:
            _assert_blocked(resp)
            break
    assert statuses[-1] == 403, statuses
    assert set(statuses[:-1]) == {401}

    bans = client.get("/admin/bans", headers=ADMIN).json()["bans"]
    assert any(b["kind"] == "ip" and b["value"] == attacker for b in bans)
    # Even a valid key is refused from the banned IP ...
    _assert_blocked(client.get("/v1/buckets/finance/objects", headers=hdr(key, attacker)))
    # ... while the legitimate user from home is unaffected.
    assert client.get("/v1/buckets/finance/objects", headers=hdr(key)).status_code == 200
    alerts = client.get("/admin/alerts", headers=ADMIN).json()["alerts"]
    assert any(a["attack_type"] == "brute_force" and a["verdict"] == "block" for a in alerts)


def test_ransomware_is_blocked_and_bucket_locked(client: TestClient) -> None:
    owner = new_key(client, "owner")
    setup_bucket(client, owner, "eng", n=12)
    victim = new_key(client, "victim")
    victim_id = victim.split("_")[1]
    attacker = "203.0.113.77"
    blocked_at = None
    for i in range(12):
        name = f"doc-{i}.txt"
        r = client.get(obj("eng", name), headers=hdr(victim, attacker, "BR"))
        if r.status_code != 200:
            blocked_at = ("read", i, r)
            break
        r = client.put(
            obj("eng", name), content=os.urandom(16384), headers=hdr(victim, attacker, "BR")
        )
        if r.status_code != 201:
            blocked_at = ("write", i, r)
            break
    assert blocked_at is not None, "ransomware was never blocked"
    _assert_blocked(blocked_at[2])

    assert services(client).db.is_bucket_locked("eng")
    locks = client.get("/admin/lockdowns", headers=ADMIN).json()["lockdowns"]
    assert [lk["bucket"] for lk in locks] == ["eng"]
    keys = {k["key_id"]: k for k in client.get("/admin/keys", headers=ADMIN).json()["keys"]}
    assert keys[victim_id]["revoked"] is True

    # The bucket is read-only now: writes and deletes from a legitimate key get 423.
    resp = client.put(obj("eng", "new.txt"), content=b"hello", headers=hdr(owner))
    assert resp.status_code == 423
    assert resp.json() == {"error": "bucket is locked"}
    assert client.delete(obj("eng", "doc-11.txt"), headers=hdr(owner)).status_code == 423
    assert client.get(obj("eng", "doc-11.txt"), headers=hdr(owner)).content == text_body(11)

    # An operator unlocks the bucket.
    assert client.delete("/admin/lockdowns/eng", headers=ADMIN).status_code == 200
    assert (
        client.put(obj("eng", "new.txt"), content=b"hello", headers=hdr(owner)).status_code == 201
    )
    assert client.delete("/admin/lockdowns/eng", headers=ADMIN).status_code == 404


def test_mass_deletion_is_blocked(client: TestClient) -> None:
    owner = new_key(client, "owner")
    setup_bucket(client, owner, "archive", n=40)
    attacker = "203.0.113.88"
    victim = new_key(client, "victim")
    statuses = []
    for i in range(40):
        resp = client.delete(obj("archive", f"doc-{i}.txt"), headers=hdr(victim, attacker, "KP"))
        statuses.append(resp.status_code)
        if resp.status_code != 204:
            break
    _assert_blocked(resp)
    assert len(statuses) < 40
    assert services(client).db.is_bucket_locked("archive")
    remaining = client.get("/v1/buckets/archive/objects", headers=hdr(owner)).json()["objects"]
    assert len(remaining) == 40 - (len(statuses) - 1)
    assert client.delete(obj("archive", "doc-39.txt"), headers=hdr(owner)).status_code == 423


# ------------------------------------------------------------------------------ admin
def test_admin_requires_token(make_client: Callable[..., TestClient]) -> None:
    client = make_client()
    for method, path in [
        ("GET", "/admin/stats"),
        ("GET", "/admin/keys"),
        ("POST", "/admin/keys"),
        ("GET", "/admin/alerts"),
        ("GET", "/admin/bans"),
        ("GET", "/admin/lockdowns"),
        ("GET", "/admin/events"),
        ("GET", "/admin/model"),
        ("DELETE", "/admin/keys/abcdefabcdef"),
    ]:
        resp = client.request(method, path, headers=hdr(ip="198.51.100.50"))
        assert resp.status_code == 401, path
        assert resp.json() == {"error": "admin authentication required"}
    resp = client.get(
        "/admin/stats", headers={"X-Admin-Token": "wrong", "X-Forwarded-For": "198.51.100.51"}
    )
    assert resp.status_code == 401

    disabled = make_client(admin_token=None)
    resp = disabled.get("/admin/stats", headers=ADMIN)
    assert resp.status_code == 503
    assert "error" in resp.json()


def test_admin_token_guessing_is_rate_limited(client: TestClient) -> None:
    h = {"X-Admin-Token": "nope", "X-Forwarded-For": "203.0.113.5"}
    codes = [client.get("/admin/stats", headers=h).status_code for _ in range(12)]
    assert codes[:10] == [401] * 10
    assert codes[-1] == 429
    # Even the right token is refused from that client for a while; others are fine.
    assert (
        client.get("/admin/stats", headers={**ADMIN, "X-Forwarded-For": "203.0.113.5"}).status_code
        == 429
    )
    assert client.get("/admin/stats", headers=ADMIN).status_code == 200


def test_admin_api_flows(client: TestClient) -> None:
    resp = client.post(
        "/admin/keys", json={"name": "svc", "allowed_buckets": ["finance"]}, headers=ADMIN
    )
    assert resp.status_code == 201
    created = resp.json()
    assert created["api_key"].startswith(f"jym_{created['key_id']}_")
    assert created["allowed_buckets"] == ["finance"]
    assert client.post("/admin/keys", json={"name": ""}, headers=ADMIN).status_code == 422
    assert (
        client.post(
            "/admin/keys", json={"name": "x", "allowed_buckets": ["BAD"]}, headers=ADMIN
        ).status_code
        == 400
    )
    assert (
        client.post("/admin/keys", json={"name": "x", "extra": 1}, headers=ADMIN).status_code == 422
    )

    listing = client.get("/admin/keys", headers=ADMIN)
    assert created["api_key"] not in listing.text
    assert created["api_key"].split("_", 2)[2] not in listing.text
    assert client.delete("/admin/keys/ffffffffffff", headers=ADMIN).status_code == 404
    assert client.delete(f"/admin/keys/{created['key_id']}", headers=ADMIN).json() == {
        "id": created["key_id"],
        "status": "revoked",
    }

    # Produce an alert + bans through brute force, then manage them.
    for i in range(40):
        r = client.get("/v1/buckets/finance/objects", headers=hdr(f"bad{i}", "203.0.113.99"))
        if r.status_code == 403:
            break
    alerts = client.get("/admin/alerts?limit=5", headers=ADMIN).json()["alerts"]
    assert alerts
    alert_id = alerts[0]["alert_id"]
    assert client.get("/admin/alerts?severity=critical", headers=ADMIN).status_code == 200
    assert client.get("/admin/alerts?severity=bogus", headers=ADMIN).status_code == 422
    ack = client.post(f"/admin/alerts/{alert_id}/ack", headers=ADMIN)
    assert ack.json() == {"alert_id": alert_id, "acknowledged": True}
    assert client.post("/admin/alerts/nope/ack", headers=ADMIN).status_code == 404
    open_alerts = client.get("/admin/alerts?unacknowledged_only=true", headers=ADMIN).json()
    assert alert_id not in {a["alert_id"] for a in open_alerts["alerts"]}

    bans = client.get("/admin/bans", headers=ADMIN).json()["bans"]
    ip_ban = next(b for b in bans if b["value"] == "203.0.113.99")
    assert client.delete(f"/admin/bans/{ip_ban['ban_id']}", headers=ADMIN).status_code == 200
    assert client.delete(f"/admin/bans/{ip_ban['ban_id']}", headers=ADMIN).status_code == 404

    stats = client.get("/admin/stats", headers=ADMIN).json()
    for k in (
        "total_events",
        "by_verdict",
        "by_attack_type",
        "alerts_open",
        "active_bans",
        "locked_buckets",
        "revoked_keys",
        "timeline",
    ):
        assert k in stats
    assert stats["by_verdict"]["block"] >= 1
    assert stats["revoked_keys"] == 1
    day = client.get("/admin/stats?hours=24", headers=ADMIN).json()
    assert len(day["timeline"]) >= 24
    assert client.get("/admin/stats?hours=0", headers=ADMIN).status_code == 422

    assert client.get("/admin/events?limit=5", headers=ADMIN).json()["events"]
    assert client.get("/admin/events?limit=0", headers=ADMIN).status_code == 422
    model = client.get("/admin/model", headers=ADMIN).json()
    assert model["models_ready"] is False
    assert model["training_in_progress"] is False


# ------------------------------------------------------------------------------ http hygiene
def test_security_headers(client: TestClient) -> None:
    api = client.get("/healthz")
    for name, value in [
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
    ]:
        assert api.headers[name] == value
    assert api.headers["content-security-policy"] == API_CSP
    assert api.headers["cache-control"] == "no-store"
    assert "access-control-allow-origin" not in api.headers
    page = client.get("/")
    assert page.headers["content-security-policy"] == DASHBOARD_CSP
    assert page.headers["x-frame-options"] == "DENY"
    assert "server" not in {k.lower() for k in api.headers if k.lower() == "x-powered-by"}
    err = client.get("/v1/buckets/x/objects")
    assert err.headers["x-content-type-options"] == "nosniff"
    pre = client.options(
        "/healthz",
        headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "GET"},
    )
    assert "access-control-allow-origin" not in pre.headers


def test_cors_only_for_configured_origins(make_client: Callable[..., TestClient]) -> None:
    client = make_client(allowed_origins=["https://soc.example"])
    ok = client.get("/healthz", headers={"Origin": "https://soc.example"})
    assert ok.headers["access-control-allow-origin"] == "https://soc.example"
    bad = client.get("/healthz", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in bad.headers


def test_dashboard_is_served(client: TestClient) -> None:
    page = client.get("/")
    assert page.status_code == 200
    assert page.headers["content-type"].startswith("text/html")
    html = page.text
    assert "/static/app.js" in html and "/static/style.css" in html
    assert "http://" not in html and "https://" not in html  # no external resources
    assert "<script>" not in html  # no inline script (CSP)
    js = client.get("/static/app.js")
    assert js.status_code == 200
    assert "innerHTML" not in js.text.replace("innerHTML is never used", "")
    assert "sessionStorage" in js.text and "localStorage" not in js.text
    assert client.get("/static/style.css").status_code == 200
    assert client.get("/static/../app.py").status_code == 404


def test_unknown_route_and_method(client: TestClient) -> None:
    assert client.get("/nope").json() == {"error": "not found"}
    assert client.post("/healthz").status_code == 405


def test_master_key_file_and_db_permissions(client: TestClient) -> None:
    data_dir = services(client).settings.data_dir
    assert (data_dir / "master.key").stat().st_mode & 0o777 == 0o600
    assert (data_dir / "jyuneslymer.db").stat().st_mode & 0o077 == 0


def test_objects_survive_restart(tmp_path: Path) -> None:
    data_dir = tmp_path / "persist"
    with TestClient(create_app(_settings(data_dir))) as c1:
        key = new_key(c1)
        setup_bucket(c1, key)
        c1.put(obj("finance", "k.txt"), content=b"persistent", headers=hdr(key))
    with TestClient(create_app(_settings(data_dir))) as c2:
        assert c2.get(obj("finance", "k.txt"), headers=hdr(key)).content == b"persistent"


# ------------------------------------------------------------------------------ hybrid models
@pytest.fixture(scope="module")
def model_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    data_dir = tmp_path_factory.mktemp("models-data")
    settings = Settings(data_dir=data_dir, training_hours=4.0, training_users=14, auto_train=False)
    train_models(settings, rounds=1, attacks_per_type=2, eval_rounds=1, eval_attacks_per_type=1)
    return settings.resolved_model_dir


def test_hybrid_mode_with_trained_models(
    make_client: Callable[..., TestClient], model_dir: Path
) -> None:
    client = make_client(model_dir=model_dir)
    assert client.get("/healthz").json()["models_ready"] is True
    assert client.get("/admin/model", headers=ADMIN).json()["mode"] == "hybrid"
    key = new_key(client)
    setup_bucket(client, key, n=16)
    for i in range(16):
        assert client.get(obj("finance", f"doc-{i}.txt"), headers=hdr(key)).status_code == 200
    # Ransomware is still stopped with models loaded.
    attacker = "203.0.113.123"
    blocked = False
    for i in range(16):
        r = client.get(obj("finance", f"doc-{i}.txt"), headers=hdr(key, attacker, "CN"))
        if r.status_code == 403:
            blocked = True
            break
        r = client.put(
            obj("finance", f"doc-{i}.txt"),
            content=os.urandom(8192),
            headers=hdr(key, attacker, "CN"),
        )
        if r.status_code in (403, 423):
            blocked = True
            break
    assert blocked


def test_background_training_on_startup(
    make_client: Callable[..., TestClient],
    model_dir: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Missing models + auto_train: the gateway starts in rules-only mode immediately and
    # trains in the background. Training is stubbed (copies pre-trained models) for speed.
    import threading

    from jyuneslymer.detection import training

    release = threading.Event()

    def fake_train(settings: Settings, out_dir: Path | None = None, **_: Any) -> dict:
        assert release.wait(30)
        shutil.copytree(model_dir, out_dir, dirs_exist_ok=True)
        return {}

    monkeypatch.setattr(training, "train_models", fake_train)
    target = tmp_path / "bg-models"
    client = make_client(auto_train=True, model_dir=target)
    svc = services(client)
    assert client.get("/healthz").json()["models_ready"] is False
    assert client.get("/admin/model", headers=ADMIN).json()["training_in_progress"] is True
    key = new_key(client)
    assert client.put("/v1/buckets/finance", headers=hdr(key)).status_code == 201
    release.set()
    assert svc.wait_for_models(timeout=30) is True
    assert client.get("/healthz").json()["models_ready"] is True


# ------------------------------------------------------------------------------ live demo
def test_live_demo_against_in_process_gateway(client: TestClient) -> None:
    """The simulator's live demo, driven over the HTTP contract (rules-only mode)."""
    from jyuneslymer.simulator import run_live_demo

    report = run_live_demo(
        "http://testserver",
        ADMIN_TOKEN,
        scenarios=["brute_force", "ransomware", "mass_deletion", "enumeration"],
        pace=0.0,
        seed=11,
        transport=client._transport,
    )
    assert report["ok"] is True, report["error"]
    assert report["normal"]["wrongly_blocked"] == 0
    for name, result in report["scenarios"].items():
        assert result["blocked"], (name, result)
        assert result["error"] is None
