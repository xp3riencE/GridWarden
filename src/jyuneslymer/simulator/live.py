"""Live attack demonstration against a *running* JyuneslyMer gateway.

``run_live_demo`` talks to the gateway over plain HTTP (httpx) exactly like real
clients and attackers would:

1. creates demo API keys through the admin API and a few buckets,
2. uploads seed objects and produces a short burst of legitimate traffic from
   the users' home addresses (so their behaviour profile exists),
3. replays each requested attack scenario from its own attacker address and
   records when (and whether) the gateway stopped it.

Geography is simulated with ``X-Forwarded-For`` / ``X-Geo-Country``, so start the
gateway with ``JYM_TRUST_PROXY_HEADERS=true`` for the demo. Nothing here imports
the server code; the demo only depends on the public HTTP contract.
"""

from __future__ import annotations

import logging
import os
import random
import secrets
import time
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from ..models import AttackType
from .scenarios import ATTACKER_AGENTS, SENSITIVE_GUESSES, IpAllocator

__all__ = ["SCENARIO_BUDGETS", "run_live_demo"]

logger = logging.getLogger(__name__)

POLICY_BLOCK_ERROR = "request blocked by security policy"
TRANSPORT_ERROR = "transport_error"
MAX_CONSECUTIVE_TRANSPORT_ERRORS = 3

ATTACKS: tuple[AttackType, ...] = tuple(a for a in AttackType if a is not AttackType.NORMAL)

# Upper bound of requests per scenario: the demo never runs away, even if nothing blocks it.
SCENARIO_BUDGETS: dict[AttackType, int] = {
    AttackType.BRUTE_FORCE: 80,
    AttackType.DATA_EXFILTRATION: 120,
    AttackType.ENUMERATION: 150,
    AttackType.RANSOMWARE: 80,
    AttackType.MASS_DELETION: 80,
    AttackType.CREDENTIAL_MISUSE: 25,
}

# Countries the attacker of each scenario appears to come from (None = no geo header).
_ATTACK_ORIGIN: dict[AttackType, str | None] = {
    AttackType.BRUTE_FORCE: "RU",
    AttackType.DATA_EXFILTRATION: "CN",
    AttackType.ENUMERATION: "NG",
    AttackType.RANSOMWARE: "KP",
    AttackType.MASS_DELETION: "RU",
    AttackType.CREDENTIAL_MISUSE: "BR",
}

_WORDS = (
    "invoice", "customer", "quarter", "revenue", "forecast", "meeting", "project", "delivery",
    "contract", "payment", "summary", "report", "total", "budget", "region", "status", "order",
    "approved", "pending", "review", "team", "plan", "update", "risk", "account", "service",
)
_HOME_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/121.0"
_SERVICE_AGENT = "jym-ingest/1.2 python-httpx"


@dataclass(slots=True)
class _Actor:
    """Someone who sends requests: a demo user, a service or an attacker."""

    name: str
    ip: str
    country: str | None
    agent: str
    api_key: str | None = None
    key_id: str | None = None
    use_x_api_key: bool = False

    def headers(self, api_key: str | None = None) -> dict[str, str]:
        h = {"X-Forwarded-For": self.ip, "User-Agent": self.agent}
        if self.country:
            h["X-Geo-Country"] = self.country
        key = api_key if api_key is not None else self.api_key
        if key:
            if self.use_x_api_key:
                h["X-API-Key"] = key
            else:
                h["Authorization"] = f"Bearer {key}"
        return h


@dataclass(slots=True)
class _Req:
    method: str
    path: str
    actor: _Actor
    content: bytes | None = None
    params: dict[str, str] | None = None
    api_key: str | None = None  # overrides the actor's key (brute force)


@dataclass(slots=True)
class _Res:
    status: int | None  # None = transport error / timeout
    error: str | None = None  # "error" field of a JSON error body


@dataclass(slots=True)
class _Traffic:
    """Counters for legitimate traffic."""

    requests_sent: int = 0
    wrongly_blocked: int = 0
    status_counts: Counter[str] = field(default_factory=Counter)

    def as_dict(self) -> dict[str, Any]:
        return {
            "requests_sent": self.requests_sent,
            "wrongly_blocked": self.wrongly_blocked,
            "status_counts": dict(sorted(self.status_counts.items())),
        }


class _DemoAborted(Exception):
    """Setup failed; the report explains why."""


def _status_name(res: _Res) -> str:
    return TRANSPORT_ERROR if res.status is None else str(res.status)


def _is_block(res: _Res, valid_key: bool) -> bool:
    """Did the gateway stop this request as a security measure?"""
    if res.status == 403:
        return res.error is not None and "blocked" in res.error.lower()
    if res.status == 423:  # bucket put under read-only lockdown
        return True
    # A key that worked before and is now rejected has been revoked by the gateway.
    return res.status == 401 and valid_key


def _text_body(rng: random.Random, size: int) -> bytes:
    words: list[str] = []
    length = 0
    while length < size:
        w = rng.choice(_WORDS)
        if rng.random() < 0.2:
            w = f"{w}:{rng.randint(0, 99999)}"
        words.append(w)
        length += len(w) + 1
    return " ".join(words).encode()[:size]


def _invalid_api_key(rng: random.Random, key_id: str | None = None) -> str:
    kid = key_id or f"{rng.getrandbits(48):012x}"
    secret = "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
                     for _ in range(43))
    return f"jym_{kid}_{secret}"


def _obj_path(bucket: str, key: str) -> str:
    return f"/v1/buckets/{quote(bucket, safe='')}/objects/{quote(key, safe='/')}"


def _list_path(bucket: str) -> str:
    return f"/v1/buckets/{quote(bucket, safe='')}/objects"


class _Demo:
    def __init__(self, client: httpx.Client, admin_token: str, rng: random.Random,
                 pace: float) -> None:
        self.client = client
        self.admin_token = admin_token
        self.rng = rng
        self.pace = pace
        self.ips = IpAllocator()
        self.tag = f"{rng.getrandbits(24):06x}"
        self.legit = _Traffic()
        self.actors: list[_Actor] = []
        self.burned: set[str] = set()  # key ids that were blocked (possibly revoked)
        self.buckets: dict[str, list[str]] = {}  # bucket -> seeded keys
        self._victim_rr = 0

    # ------------------------------------------------------------------------ transport
    def send(self, req: _Req) -> _Res:
        headers = req.actor.headers(req.api_key)
        try:
            resp = self.client.request(req.method, req.path, headers=headers,
                                       content=req.content, params=req.params)
        except httpx.HTTPError as exc:
            logger.warning("%s %s failed: %s", req.method, req.path, type(exc).__name__)
            return _Res(status=None)
        error: str | None = None
        if resp.status_code >= 400:
            try:
                body = resp.json()
            except ValueError:
                body = None
            if isinstance(body, dict):
                raw = body.get("error", body.get("detail"))
                error = raw if isinstance(raw, str) else None
        return _Res(status=resp.status_code, error=error)

    def admin(self, method: str, path: str, json: dict[str, Any] | None = None
              ) -> httpx.Response | None:
        try:
            return self.client.request(method, path, json=json,
                                       headers={"X-Admin-Token": self.admin_token})
        except httpx.HTTPError as exc:
            logger.warning("admin %s %s failed: %s", method, path, type(exc).__name__)
            return None

    def legit_send(self, req: _Req) -> _Res:
        res = self.send(req)
        self.legit.requests_sent += 1
        self.legit.status_counts[_status_name(res)] += 1
        if _is_block(res, valid_key=True):
            self.legit.wrongly_blocked += 1
            if req.actor.key_id:
                self.burned.add(req.actor.key_id)
        if self.pace:
            time.sleep(self.pace)
        return res

    # ---------------------------------------------------------------------------- setup
    def new_user(self, name: str, country: str, agent: str = _HOME_AGENT) -> _Actor:
        resp = self.admin("POST", "/admin/keys", json={"name": f"demo-{name}-{self.tag}"})
        if resp is None:
            raise _DemoAborted("gateway unreachable while creating API keys")
        if resp.status_code != 201:
            raise _DemoAborted(f"admin API refused key creation (HTTP {resp.status_code})")
        try:
            data = resp.json()
            api_key, key_id = str(data["api_key"]), str(data["key_id"])
        except (ValueError, KeyError, TypeError) as exc:
            raise _DemoAborted("unexpected response from POST /admin/keys") from exc
        actor = _Actor(name=name, ip=self.ips.allocate(self.rng, country), country=country,
                       agent=agent, api_key=api_key, key_id=key_id)
        self.actors.append(actor)
        return actor

    def create_bucket(self, owner: _Actor, suffix: str, n_objects: int) -> str:
        bucket = f"jym-demo-{self.tag}-{suffix}"
        res = self.legit_send(_Req("PUT", f"/v1/buckets/{bucket}", owner))
        if res.status not in (200, 201, 204):
            raise _DemoAborted(f"could not create bucket {bucket} (status {_status_name(res)})")
        keys: list[str] = []
        prefixes = ("reports/2025/", "invoices/2025/", "docs/", "exports/")
        for i in range(n_objects):
            key = f"{self.rng.choice(prefixes)}{suffix}-{i:03d}.txt"
            body = _text_body(self.rng, self.rng.randint(2_000, 8_000))
            res = self.legit_send(_Req("PUT", _obj_path(bucket, key), owner, content=body))
            if res.status in (200, 201):
                keys.append(key)
        self.buckets[bucket] = keys
        return bucket

    def normal_activity(self, user: _Actor, bucket: str, n: int, *, writes: bool) -> None:
        keys = self.buckets.get(bucket) or ["missing.txt"]
        for i in range(n):
            roll = self.rng.random()
            if i % 8 == 0 or roll < 0.12:
                self.legit_send(_Req("GET", _list_path(bucket), user,
                                     params={"prefix": self.rng.choice(("", "docs/", "reports/")),
                                             "limit": "100"}))
            elif writes and roll < 0.4:
                key = f"docs/notes-{user.name}-{i:03d}.txt"
                body = _text_body(self.rng, self.rng.randint(500, 4_000))
                self.legit_send(_Req("PUT", _obj_path(bucket, key), user, content=body))
            else:
                self.legit_send(_Req("GET", _obj_path(bucket, self.rng.choice(keys)), user))

    def victim(self, bucket: str) -> _Actor:
        """An established, not yet blocked user whose key the attacker 'stole'."""
        users = [a for a in self.actors if a.key_id not in self.burned]
        if users:
            actor = users[self._victim_rr % len(users)]
            self._victim_rr += 1
            return actor
        actor = self.new_user(f"user{len(self.actors)}", "TR")
        self.normal_activity(actor, bucket, 22, writes=False)
        return actor

    def attacker(self, scenario: AttackType, victim: _Actor | None) -> _Actor:
        country = _ATTACK_ORIGIN[scenario]
        return _Actor(
            name=f"attacker-{scenario.value}", ip=self.ips.allocate(self.rng, country),
            country=country, agent=self.rng.choice(ATTACKER_AGENTS),
            api_key=victim.api_key if victim else None,
            key_id=victim.key_id if victim else None,
            use_x_api_key=self.rng.random() < 0.3,
        )

    # ------------------------------------------------------------------------ scenarios
    def run_scenario(self, scenario: AttackType, reqs: Iterable[_Req], budget: int,
                     *, valid_key: bool, attacker: _Actor, pace: float = 0.0) -> dict[str, Any]:
        sent, first_block, consecutive_errors = 0, None, 0
        counts: Counter[str] = Counter()
        error: str | None = None
        for req in reqs:
            if sent >= budget:
                break
            res = self.send(req)
            sent += 1
            counts[_status_name(res)] += 1
            if res.status is None:
                consecutive_errors += 1
                if consecutive_errors >= MAX_CONSECUTIVE_TRANSPORT_ERRORS:
                    error = "gateway unreachable"
                    break
                continue
            consecutive_errors = 0
            if _is_block(res, valid_key):
                first_block = sent
                break
            if pace:
                time.sleep(pace)
        if first_block is not None and attacker.key_id:
            self.burned.add(attacker.key_id)
        return {
            "requests_sent": sent,
            "blocked": first_block is not None,
            "first_block_at_request": first_block,
            "status_counts": dict(sorted(counts.items())),
            "attacker_ip": attacker.ip,
            "attacker_country": attacker.country,
            "compromised_key_id": attacker.key_id,
            "error": error,
        }

    def brute_force(self, bucket: str, attacker: _Actor) -> Iterator[_Req]:
        known_ids = [a.key_id for a in self.actors if a.key_id]
        while True:
            # Guessed key ids, plus real key ids with guessed secrets (credential stuffing).
            kid = self.rng.choice(known_ids) if known_ids and self.rng.random() < 0.3 else None
            yield _Req("GET", _list_path(bucket), attacker, api_key=_invalid_api_key(self.rng, kid))

    def exfiltration(self, bucket: str, attacker: _Actor) -> Iterator[_Req]:
        yield _Req("GET", _list_path(bucket), attacker, params={"limit": "1000"})
        keys = list(self.buckets.get(bucket) or ["missing.txt"])
        while True:
            self.rng.shuffle(keys)
            for key in keys:
                yield _Req("GET", _obj_path(bucket, key), attacker)

    def enumeration(self, bucket: str, attacker: _Actor) -> Iterator[_Req]:
        prefixes = ("", "a", "b", "admin/", "backup/", "config/", "db/", "keys/", "private/",
                    "secrets/", "tmp/", "users/", "payroll/", ".git/", "exports/", "reports/")
        guessed_buckets = ("backup", "prod-db", "secrets", "internal", "terraform-state")
        while True:
            roll = self.rng.random()
            if roll < 0.5:
                yield _Req("GET", _list_path(bucket), attacker,
                           params={"prefix": self.rng.choice(prefixes), "limit": "1000"})
            elif roll < 0.65:
                other = f"{self.rng.choice(guessed_buckets)}-{self.tag}"
                yield _Req("GET", _list_path(other), attacker)
            else:
                yield _Req("GET", _obj_path(bucket, self.rng.choice(SENSITIVE_GUESSES)), attacker)

    def ransomware(self, bucket: str, attacker: _Actor) -> Iterator[_Req]:
        yield _Req("GET", _list_path(bucket), attacker, params={"limit": "1000"})
        keys = list(self.buckets.get(bucket) or ["missing.txt"])
        while True:
            for key in keys:
                yield _Req("GET", _obj_path(bucket, key), attacker)
                # Real ciphertext-like payload: ~7.99 bits/byte of entropy.
                ciphertext = os.urandom(self.rng.randint(16_384, 32_768))
                yield _Req("PUT", _obj_path(bucket, key), attacker, content=ciphertext)

    def mass_deletion(self, bucket: str, attacker: _Actor) -> Iterator[_Req]:
        yield _Req("GET", _list_path(bucket), attacker, params={"limit": "1000"})
        for key in list(self.buckets.get(bucket, [])):
            yield _Req("DELETE", _obj_path(bucket, key), attacker)
        i = 0
        while True:  # keep going after the known keys: guessed names, mostly 404
            i += 1
            yield _Req("DELETE", _obj_path(bucket, f"docs/archive-{i:04d}.txt"), attacker)

    def credential_misuse(self, bucket: str, attacker: _Actor) -> Iterator[_Req]:
        keys = list(self.buckets.get(bucket) or ["missing.txt"])
        while True:
            if self.rng.random() < 0.3:
                yield _Req("GET", _list_path(bucket), attacker)
            else:
                yield _Req("GET", _obj_path(bucket, self.rng.choice(keys)), attacker)


def _validate(base_url: str, admin_token: str, scenarios: list[str] | None, timeout: float
              ) -> list[AttackType]:
    parts = urlsplit(base_url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError("base_url must be an absolute http(s) URL")
    if not isinstance(admin_token, str) or not admin_token:
        raise ValueError("admin_token is required")
    if not (isinstance(timeout, int | float) and 0 < timeout <= 300):
        raise ValueError("timeout must be in (0, 300] seconds")
    if scenarios is None:
        return list(ATTACKS)
    selected: list[AttackType] = []
    valid = {a.value: a for a in ATTACKS}
    for name in scenarios:
        attack = valid.get(str(name).strip().lower())
        if attack is None:
            raise ValueError(f"unknown scenario {name!r}; choose from {sorted(valid)}")
        if attack not in selected:
            selected.append(attack)
    return selected


def run_live_demo(
    base_url: str,
    admin_token: str,
    scenarios: list[str] | None = None,
    timeout: float = 10.0,
    *,
    pace: float = 0.02,
    seed: int | None = None,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    """Drive a running gateway through normal traffic and attack scenarios.

    ``scenarios`` are :class:`AttackType` values (default: every attack). ``pace`` is
    the pause between legitimate requests in seconds; ``seed`` makes names and
    addresses reproducible; ``transport`` lets tests inject an ``httpx.MockTransport``.
    Network failures never raise: they are recorded in the returned report.
    """
    selected = _validate(base_url, admin_token, scenarios, timeout)
    rng = random.Random(seed if seed is not None else secrets.randbits(64))
    started = time.monotonic()
    report: dict[str, Any] = {
        "ok": False,
        "base_url": base_url,
        "started_at": datetime.now(UTC).isoformat(),
        "health": None,
        "setup": {},
        "normal": {},
        "scenarios": {},
        "summary": {},
        "error": None,
    }
    client = httpx.Client(base_url=base_url, timeout=httpx.Timeout(timeout),
                          transport=transport, follow_redirects=False)
    demo = _Demo(client, admin_token, rng, max(0.0, pace))
    try:
        with client:
            report["health"] = _health(client)
            if report["health"] is None:
                raise _DemoAborted("gateway unreachable (GET /healthz failed)")
            _run(demo, selected, report)
            report["ok"] = True
    except _DemoAborted as exc:
        report["error"] = str(exc)
        logger.warning("live demo aborted: %s", exc)
    finally:
        report["normal"] = demo.legit.as_dict()
        results = report["scenarios"].values()
        report["summary"] = {
            "scenarios_run": len(report["scenarios"]),
            "scenarios_blocked": sum(1 for r in results if r["blocked"]),
            "legit_requests": demo.legit.requests_sent,
            "legit_wrongly_blocked": demo.legit.wrongly_blocked,
            "duration_s": round(time.monotonic() - started, 3),
        }
        report["finished_at"] = datetime.now(UTC).isoformat()
    return report


def _health(client: httpx.Client) -> dict[str, Any] | None:
    try:
        resp = client.get("/healthz")
    except httpx.HTTPError:
        return None
    try:
        body = resp.json()
    except ValueError:
        body = None
    return {"status_code": resp.status_code, "body": body if isinstance(body, dict) else None}


def _run(demo: _Demo, selected: list[AttackType], report: dict[str, Any]) -> None:
    # --- setup: keys, buckets, seed objects (all legitimate traffic)
    ingest = demo.new_user("ingest", "DE", agent=_SERVICE_AGENT)
    alice = demo.new_user("alice", "TR")
    bob = demo.new_user("bob", "TR")
    finance = demo.create_bucket(ingest, "finance", 14)
    eng = demo.create_bucket(ingest, "eng", 10)
    archive = demo.create_bucket(ingest, "archive", 8)
    report["setup"] = {
        "keys_created": [a.key_id for a in demo.actors],
        "buckets": sorted(demo.buckets),
        "objects_uploaded": sum(len(v) for v in demo.buckets.values()),
    }
    # --- normal behaviour from the users' home addresses
    demo.normal_activity(alice, finance, 24, writes=False)
    demo.normal_activity(bob, eng, 24, writes=True)
    demo.normal_activity(alice, archive, 4, writes=False)

    # --- attacks: each scenario has its own attacker address and, if needed, a victim key
    targets = {
        AttackType.BRUTE_FORCE: finance,
        AttackType.DATA_EXFILTRATION: finance,
        AttackType.ENUMERATION: finance,
        AttackType.RANSOMWARE: eng,
        AttackType.MASS_DELETION: archive,
        AttackType.CREDENTIAL_MISUSE: finance,
    }
    for scenario in selected:
        bucket = targets[scenario]
        budget = SCENARIO_BUDGETS[scenario]
        if scenario is AttackType.BRUTE_FORCE:
            attacker = demo.attacker(scenario, None)  # no valid key: guesses only
            result = demo.run_scenario(scenario, demo.brute_force(bucket, attacker), budget,
                                       valid_key=False, attacker=attacker)
        else:
            attacker = demo.attacker(scenario, demo.victim(finance))
            make = {
                AttackType.DATA_EXFILTRATION: demo.exfiltration,
                AttackType.ENUMERATION: demo.enumeration,
                AttackType.RANSOMWARE: demo.ransomware,
                AttackType.MASS_DELETION: demo.mass_deletion,
                AttackType.CREDENTIAL_MISUSE: demo.credential_misuse,
            }[scenario]
            # Credential misuse is "moderate activity": paced like a person, not a script.
            pace = demo.pace * 5 if scenario is AttackType.CREDENTIAL_MISUSE else 0.0
            result = demo.run_scenario(scenario, make(bucket, attacker), budget, valid_key=True,
                                       attacker=attacker, pace=pace)
        report["scenarios"][scenario.value] = result
        logger.info("scenario %s: sent=%d blocked=%s", scenario.value, result["requests_sent"],
                    result["blocked"])

