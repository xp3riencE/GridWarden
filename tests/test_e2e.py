"""End-to-end: a compact version of the live demo through the real FastAPI app.

The gateway runs in-process (TestClient) with real, small hybrid models, real envelope
encryption, real local storage and SQLite. Event timestamps come from an injected clock so
the behavioural features (rates, time of day) are deterministic. Every scenario runs both
during working hours and at night, because time of day is itself a detection signal.
"""

from __future__ import annotations

import random
import warnings
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    from fastapi.testclient import TestClient

from jyuneslymer.api import create_app
from jyuneslymer.config import Settings
from jyuneslymer.detection import train_models

pytestmark = pytest.mark.filterwarnings("ignore::DeprecationWarning")

ADMIN_TOKEN = "e2e-admin-token-0123456789abcdef"
ADMIN = {"X-Admin-Token": ADMIN_TOKEN}
HOME = ("198.51.100.20", "TR")
OFFICE = ("198.51.100.77", "TR")
DAY = 14  # 14:00 UTC
EVENING = 22  # 22:00 UTC: late work, inside the "off hours" band
NIGHT = 2  # 02:00 UTC
N_DOCS = 24
BUDGET = 40  # an attack must be stopped within this many requests


# ------------------------------------------------------------------------------ fixtures
class SimClock:
    """Monotonic fake clock: each access event is ``step`` seconds after the previous one."""

    def __init__(self, start: datetime, step: float = 4.0) -> None:
        self.now = start
        self.step = step

    def __call__(self) -> datetime:
        self.now += timedelta(seconds=self.step)
        return self.now

    def jump_to_hour(self, hour: int) -> None:
        nxt = (self.now + timedelta(days=1)).replace(hour=hour, minute=0, second=0)
        self.now = nxt


@pytest.fixture(scope="module")
def model_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    data_dir = tmp_path_factory.mktemp("e2e-models")
    settings = Settings(data_dir=data_dir, training_hours=6.0, training_users=20, auto_train=False)
    train_models(settings, rounds=1, attacks_per_type=3, eval_rounds=1, eval_attacks_per_type=1)
    return settings.resolved_model_dir


@dataclass
class Gateway:
    client: TestClient
    clock: SimClock
    settings: Settings
    keys: dict[str, str] = field(default_factory=dict)

    # -- helpers -------------------------------------------------------------------------
    def new_key(self, name: str) -> str:
        resp = self.client.post("/admin/keys", json={"name": name}, headers=ADMIN)
        assert resp.status_code == 201, resp.text
        self.keys[name] = resp.json()["api_key"]
        return self.keys[name]

    def admin(self, path: str) -> Any:
        resp = self.client.get(path, headers=ADMIN)
        assert resp.status_code == 200, resp.text
        return resp.json()

    def revoked(self, api_key: str) -> bool:
        key_id = api_key.split("_")[1]
        keys = self.admin("/admin/keys")["keys"]
        return next(k for k in keys if k["key_id"] == key_id)["revoked"]


def hdr(api_key: str | None, where: tuple[str, str] = HOME) -> dict[str, str]:
    h = {"X-Forwarded-For": where[0], "X-Geo-Country": where[1], "User-Agent": "e2e/1.0"}
    if api_key is not None:
        h["X-API-Key"] = api_key
    return h


def obj(bucket: str, key: str) -> str:
    return f"/v1/buckets/{bucket}/objects/{key}"


def doc(i: int, size: int = 3000) -> bytes:
    line = f"Board minutes {i}: budget, hiring plan and customer notes (confidential).\n"
    return (line * (size // len(line) + 1)).encode()[:size]


@pytest.fixture
def make_gateway(tmp_path: Path, model_dir: Path) -> Iterator[Callable[[int], Gateway]]:
    opened: list[TestClient] = []

    def factory(hour: int) -> Gateway:
        settings = Settings(
            data_dir=tmp_path / f"gw{len(opened)}",
            model_dir=model_dir,
            auto_train=False,
            admin_token=ADMIN_TOKEN,
            trust_proxy_headers=True,
            webhook_url=None,
            master_key=None,
            allowed_origins=[],
            storage_backend="local",
        )
        client = TestClient(create_app(settings))
        client.__enter__()
        opened.append(client)
        # Normal activity starts at 09:00 the day before the attack.
        clock = SimClock(datetime(2025, 3, 4, 9, 0, tzinfo=UTC))
        client.app.state.services.clock = clock
        assert client.get("/healthz").json()["models_ready"] is True
        gw = Gateway(client=client, clock=clock, settings=settings)
        _seed_normal_history(gw)
        clock.jump_to_hour(hour)
        return gw

    yield factory
    for c in opened:
        c.__exit__(None, None, None)


def _seed_normal_history(gw: Gateway) -> None:
    """A day of ordinary work so every key has an established profile."""
    c = gw.client
    owner = gw.new_key("owner")
    analyst = gw.new_key("analyst")
    for bucket in ("finance", "archive"):
        assert c.put(f"/v1/buckets/{bucket}", headers=hdr(owner)).status_code == 201
    for i in range(N_DOCS):
        r = c.put(obj("finance", f"reports/doc-{i}.txt"), content=doc(i), headers=hdr(owner))
        assert r.status_code == 201, r.text
    for i in range(6):
        r = c.put(obj("archive", f"2024/log-{i}.txt"), content=doc(100 + i), headers=hdr(owner))
        assert r.status_code == 201, r.text
    rng = random.Random(1)
    for _ in range(3):  # a few working sessions
        for who, where in ((owner, HOME), (analyst, OFFICE)):
            assert (
                c.get(
                    "/v1/buckets/finance/objects?prefix=reports/", headers=hdr(who, where)
                ).status_code
                == 200
            )
            for i in rng.sample(range(N_DOCS), 6):
                r = c.get(obj("finance", f"reports/doc-{i}.txt"), headers=hdr(who, where))
                assert r.status_code == 200, r.text
        gw.clock.now += timedelta(minutes=40)


# ------------------------------------------------------------------------------ attacks
def _stopped(status: int) -> bool:
    return status in (403, 423)


def attack_brute_force(gw: Gateway, rng: random.Random) -> int:
    where = ("5.130.134.28", "RU")
    for n in range(1, BUDGET + 1):
        guess = f"jym_{rng.getrandbits(48):012x}_{rng.randbytes(32).hex()[:43]}"
        r = gw.client.get(obj("finance", "reports/doc-1.txt"), headers=hdr(guess, where))
        if r.status_code == 403:
            return n
        assert r.status_code == 401
    return 0


def attack_data_exfiltration(gw: Gateway, rng: random.Random) -> int:
    key, where = gw.keys["analyst"], ("36.109.13.149", "CN")
    for n in range(1, BUDGET + 1):
        r = gw.client.get(
            obj("finance", f"reports/doc-{(n - 1) % N_DOCS}.txt"), headers=hdr(key, where)
        )
        if _stopped(r.status_code):
            return n
    return 0


def attack_enumeration(gw: Gateway, rng: random.Random) -> int:
    key, where = gw.keys["analyst"], ("105.122.104.208", "NG")
    for n in range(1, BUDGET + 1):
        if n % 3 == 1:
            r = gw.client.get(
                f"/v1/buckets/finance/objects?prefix={rng.choice('abcdefgh')}",
                headers=hdr(key, where),
            )
        else:
            guess = f"backup/{rng.choice(['db', 'keys', 'payroll', 'secrets'])}-{n}.tar"
            r = gw.client.get(obj("finance", guess), headers=hdr(key, where))
        if _stopped(r.status_code):
            return n
    return 0


def attack_ransomware(
    gw: Gateway, rng: random.Random, where: tuple[str, str] = ("175.45.176.113", "KP")
) -> int:
    key = gw.keys["owner"]
    n = 0
    for i in range(N_DOCS):
        path = obj("finance", f"reports/doc-{i}.txt")
        for request in ("read", "encrypt"):
            n += 1
            if request == "read":
                r = gw.client.get(path, headers=hdr(key, where))
            else:
                r = gw.client.put(path, content=rng.randbytes(16384), headers=hdr(key, where))
            if _stopped(r.status_code):
                return n
            if n >= BUDGET:
                return 0
    return 0


def attack_mass_deletion(
    gw: Gateway, rng: random.Random, where: tuple[str, str] = ("5.133.101.83", "RU")
) -> int:
    key = gw.keys["owner"]
    for n in range(1, min(BUDGET, N_DOCS) + 1):
        r = gw.client.delete(obj("finance", f"reports/doc-{n - 1}.txt"), headers=hdr(key, where))
        if _stopped(r.status_code):
            return n
    return 0


def attack_credential_misuse(gw: Gateway, rng: random.Random) -> int:
    key, where = gw.keys["analyst"], ("189.9.34.121", "BR")
    gw.clock.step = 25.0  # low and slow
    for n in range(1, BUDGET + 1):
        if n % 4 == 0:
            r = gw.client.get("/v1/buckets/finance/objects", headers=hdr(key, where))
        else:
            r = gw.client.get(
                obj("finance", f"reports/doc-{rng.randrange(N_DOCS)}.txt"), headers=hdr(key, where)
            )
        if _stopped(r.status_code):
            return n
    return 0


ATTACKS: dict[str, Callable[[Gateway, random.Random], int]] = {
    "brute_force": attack_brute_force,
    "data_exfiltration": attack_data_exfiltration,
    "enumeration": attack_enumeration,
    "ransomware": attack_ransomware,
    "mass_deletion": attack_mass_deletion,
    "credential_misuse": attack_credential_misuse,
}


# ------------------------------------------------------------------------------ tests
@pytest.mark.parametrize("hour", [DAY, EVENING])
def test_normal_traffic_stays_allowed(make_gateway: Callable[[int], Gateway], hour: int) -> None:
    gw = make_gateway(hour)
    c, owner, analyst = gw.client, gw.keys["owner"], gw.keys["analyst"]
    statuses: list[int] = []
    rng = random.Random(3)
    for i in rng.sample(range(N_DOCS), 10):
        statuses.append(
            c.get(obj("finance", f"reports/doc-{i}.txt"), headers=hdr(owner)).status_code
        )
        statuses.append(
            c.get(obj("finance", f"reports/doc-{i}.txt"), headers=hdr(analyst, OFFICE)).status_code
        )
    # Edit a document in place, upload a new one, clean up a temp file.
    statuses.append(
        c.put(
            obj("finance", "reports/doc-3.txt"), content=doc(3) + b"edit\n", headers=hdr(owner)
        ).status_code
    )
    statuses.append(
        c.put(obj("finance", "tmp/upload.part"), content=doc(999), headers=hdr(owner)).status_code
    )
    statuses.append(c.delete(obj("finance", "tmp/upload.part"), headers=hdr(owner)).status_code)
    statuses.append(c.get("/v1/buckets/archive/objects", headers=hdr(analyst, OFFICE)).status_code)
    # A single mistyped key is an alert at most, never a ban.
    typo = owner[:-3] + ("aaa" if not owner.endswith("aaa") else "bbb")
    assert c.get(obj("finance", "reports/doc-0.txt"), headers=hdr(typo)).status_code == 401
    statuses.append(c.get(obj("finance", "reports/doc-0.txt"), headers=hdr(owner)).status_code)

    assert all(200 <= s < 300 for s in statuses), statuses
    assert (
        c.get(obj("finance", "reports/doc-3.txt"), headers=hdr(owner)).content == doc(3) + b"edit\n"
    )
    stats = gw.admin("/admin/stats")
    assert stats["by_verdict"]["block"] == 0
    assert stats["active_bans"] == 0 and stats["revoked_keys"] == 0
    assert stats["locked_buckets"] == 0
    assert not gw.revoked(owner) and not gw.revoked(analyst)


@pytest.mark.parametrize("hour", [DAY, NIGHT])
@pytest.mark.parametrize("attack", list(ATTACKS))
def test_attack_is_blocked_and_contained(
    make_gateway: Callable[[int], Gateway], attack: str, hour: int
) -> None:
    gw = make_gateway(hour)
    stopped_at = ATTACKS[attack](gw, random.Random(f"{attack}:{hour}"))
    assert stopped_at, f"{attack} was never blocked within {BUDGET} requests"

    stats = gw.admin("/admin/stats")
    assert stats["by_verdict"]["block"] >= 1
    assert stats["active_bans"] >= 1  # at least the attacker's IP
    alerts = gw.admin("/admin/alerts?limit=50")["alerts"]
    assert any(a["verdict"] == "block" and a["actions_taken"] for a in alerts)

    owner = gw.keys["owner"]
    if attack == "brute_force":
        # The attacker is banned; legitimate users are unaffected.
        assert not gw.revoked(owner)
        assert (
            gw.client.get(obj("finance", "reports/doc-1.txt"), headers=hdr(owner)).status_code
            == 200
        )
        return

    # A stolen key is revoked (or banned) once the attack is recognised: it stops working
    # even from the victim's usual address.
    victim = gw.keys["owner" if attack in ("ransomware", "mass_deletion") else "analyst"]
    assert gw.client.get(obj("finance", "reports/doc-2.txt"), headers=hdr(victim)).status_code in (
        401,
        403,
    )
    # The data survived: an operator with a fresh key lists what is left (from the office,
    # not the address that just retried the revoked key) and finds it intact.
    fresh = gw.new_key("recovery")
    listing = gw.client.get(
        "/v1/buckets/finance/objects?prefix=reports/", headers=hdr(fresh, OFFICE)
    )
    assert listing.status_code == 200, listing.text
    intact = 0
    for item in listing.json()["objects"]:
        r = gw.client.get(obj("finance", item["key"]), headers=hdr(fresh, OFFICE))
        assert r.status_code == 200, r.text
        i = int(item["key"].removeprefix("reports/doc-").removesuffix(".txt"))
        intact += r.content == doc(i)
    assert intact >= N_DOCS - 4, f"only {intact}/{N_DOCS} documents intact after {attack}"


@pytest.mark.parametrize(("attack", "max_requests"), [("ransomware", 16), ("mass_deletion", 21)])
def test_destructive_attack_from_trusted_address_is_stopped(
    make_gateway: Callable[[int], Gateway], attack: str, max_requests: int
) -> None:
    """Malware on the owner's own machine: no geography signal, only behaviour."""
    gw = make_gateway(DAY)
    run = attack_ransomware if attack == "ransomware" else attack_mass_deletion
    stopped_at = run(gw, random.Random(attack), where=HOME)
    assert 0 < stopped_at <= max_requests, f"{attack} from HOME stopped at {stopped_at}"
    # The bucket is now read-only: nobody, not even a fresh key, can write or delete.
    assert gw.admin("/admin/lockdowns")["lockdowns"][0]["bucket"] == "finance"
    fresh = gw.new_key("operator")
    r = gw.client.put(obj("finance", "reports/new.txt"), content=b"x", headers=hdr(fresh, OFFICE))
    assert r.status_code == 423
    r = gw.client.delete(obj("finance", "reports/doc-23.txt"), headers=hdr(fresh, OFFICE))
    assert r.status_code == 423
    # Reads still work, and the last documents were never touched.
    r = gw.client.get(obj("finance", "reports/doc-23.txt"), headers=hdr(fresh, OFFICE))
    assert r.status_code == 200 and r.content == doc(23)


def test_full_live_demo_against_hybrid_gateway(make_gateway: Callable[[int], Gateway]) -> None:
    """The packaged live demo (``jyuneslymer demo``) over the HTTP contract, hybrid mode."""
    from jyuneslymer.simulator import run_live_demo

    gw = make_gateway(DAY)
    report = run_live_demo(
        "http://testserver", ADMIN_TOKEN, pace=0.0, seed=5, transport=gw.client._transport
    )
    assert report["ok"] is True, report["error"]
    assert report["normal"]["wrongly_blocked"] == 0
    assert set(report["scenarios"]) == set(ATTACKS)
    for name, result in report["scenarios"].items():
        assert result["blocked"], (name, result)
        assert result["error"] is None
    stats = gw.admin("/admin/stats")
    assert stats["by_verdict"]["block"] >= len(ATTACKS)
    assert sum(b["block"] for b in stats["timeline"]) == stats["by_verdict"]["block"]
    dashboard = gw.client.get("/")
    assert dashboard.status_code == 200
    assert dashboard.headers["content-type"].startswith("text/html")
