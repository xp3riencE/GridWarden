"""Tests for the synthetic traffic simulator and the live attack demo."""

from __future__ import annotations

import ipaddress
import json
import math
import random
import re
import time
from collections import Counter
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from jyuneslymer.models import AccessEvent, Action, AttackType
from jyuneslymer.simulator import ATTACK_SCENARIOS, generate_dataset, run_live_demo
from jyuneslymer.simulator.live import SCENARIO_BUDGETS
from jyuneslymer.simulator.scenarios import ScenarioContext
from jyuneslymer.simulator.traffic import (
    DEFAULT_START,
    default_attacks_per_type,
    simulate_normal,
)

ATTACKS = [a for a in AttackType if a is not AttackType.NORMAL]
KEY_ID_RE = re.compile(r"^[0-9a-f]{12}$")


@pytest.fixture(scope="module")
def dataset() -> list[AccessEvent]:
    return generate_dataset()


@pytest.fixture(scope="module")
def normal_ctx() -> tuple[list[AccessEvent], ScenarioContext]:
    return simulate_normal(seed=21, hours=24, n_users=30)


def _sessions(attack: AttackType, ctx: ScenarioContext, n: int = 12) -> list[list[AccessEvent]]:
    at = ctx.window_start + timedelta(hours=14)  # mid-afternoon: everybody is established
    return [ATTACK_SCENARIOS[attack](random.Random(i), at, ctx) for i in range(n)]


def _user(ctx: ScenarioContext, principal: str):
    return next(u for u in ctx.users if u.principal == principal)


# ------------------------------------------------------------------------- dataset shape
def test_deterministic_for_same_seed() -> None:
    a = generate_dataset(seed=3, hours=6, n_users=12)
    b = generate_dataset(seed=3, hours=6, n_users=12)
    assert [e.model_dump() for e in a] == [e.model_dump() for e in b]
    c = generate_dataset(seed=4, hours=6, n_users=12)
    assert [e.event_id for e in a] != [e.event_id for e in c]


def test_sorted_utc_and_labelled(dataset: list[AccessEvent]) -> None:
    stamps = [e.timestamp for e in dataset]
    assert stamps == sorted(stamps)
    assert all(t.tzinfo is not None and t.utcoffset() == timedelta(0) for t in stamps)
    assert all(e.label is not None for e in dataset)
    assert stamps[0] >= DEFAULT_START
    assert len({e.event_id for e in dataset}) == len(dataset)


def test_default_volume_attack_ratio_and_coverage(dataset: list[AccessEvent]) -> None:
    assert 20_000 <= len(dataset) <= 80_000
    labels = Counter(e.label for e in dataset)
    assert set(labels) == set(AttackType)
    ratio = 1 - labels[AttackType.NORMAL] / len(dataset)
    assert 0.05 <= ratio <= 0.15


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_attack_ratio_stable_across_seeds(seed: int) -> None:
    events = generate_dataset(seed=seed)
    ratio = sum(e.label is not AttackType.NORMAL for e in events) / len(events)
    assert 0.05 <= ratio <= 0.15


def test_runtime_bound() -> None:
    t0 = time.perf_counter()
    generate_dataset(seed=99)
    assert time.perf_counter() - t0 < 10.0


def test_attacks_per_type_default_and_zero() -> None:
    assert default_attacks_per_type(24) == 3
    assert default_attacks_per_type(2) == 2
    assert default_attacks_per_type(72) == 9
    events = generate_dataset(seed=5, hours=4, n_users=10, attacks_per_type=0)
    assert events and all(e.label is AttackType.NORMAL for e in events)


def test_small_configuration_still_covers_every_attack() -> None:
    events = generate_dataset(seed=8, hours=3, n_users=6, attacks_per_type=1)
    assert {e.label for e in events} == set(AttackType)


def test_custom_start_naive_is_utc() -> None:
    start = datetime(2026, 6, 1, 8, 0)
    events = generate_dataset(seed=2, start=start, hours=2, n_users=8, attacks_per_type=1)
    begin = start.replace(tzinfo=UTC)
    normal = [e for e in events if e.label is AttackType.NORMAL]
    assert all(begin <= e.timestamp < begin + timedelta(hours=2) for e in normal)
    assert all(e.timestamp >= begin for e in events)


@pytest.mark.parametrize(
    "kwargs",
    [{"hours": 0}, {"hours": -1}, {"hours": float("nan")}, {"n_users": 0},
     {"attacks_per_type": -1}, {"n_users": True}],
)
def test_invalid_arguments(kwargs: dict) -> None:
    with pytest.raises(ValueError):
        generate_dataset(**kwargs)


def test_addresses_and_principals_are_plausible(dataset: list[AccessEvent]) -> None:
    for ip in {e.source_ip for e in dataset}:
        addr = ipaddress.ip_address(ip)
        assert addr.version == 4 and addr.is_global, ip
    for principal in {e.principal for e in dataset}:
        assert principal == "anonymous" or KEY_ID_RE.match(principal), principal
    for e in dataset:
        if e.action is Action.WRITE:
            assert e.payload_entropy is not None and 0 <= e.payload_entropy <= 8
        else:
            assert e.payload_entropy is None


# ----------------------------------------------------------------------- hard negatives
def test_normal_traffic_contains_hard_negatives(dataset: list[AccessEvent]) -> None:
    normal = [e for e in dataset if e.label is AttackType.NORMAL]
    writes = [e for e in normal if e.action is Action.WRITE]
    high = [e for e in writes if e.payload_entropy >= 7.6]
    assert len(high) / len(writes) > 0.15  # images, archives, parquet, office files
    # Legit high-entropy writes are mostly NEW objects (not reads overwritten in place).
    read_keys: set[tuple[str, str, str | None]] = set()
    overwrites = 0
    for e in normal:
        k = (e.principal, e.bucket, e.object_key)
        if e.action is Action.READ:
            read_keys.add(k)
        elif e.action is Action.WRITE and e.payload_entropy >= 7.6 and k in read_keys:
            overwrites += 1
    assert overwrites / len(high) < 0.2
    # Some people edit low-entropy documents in place.
    assert any(
        e.action is Action.WRITE and e.payload_entropy < 6.5
        and (e.principal, e.bucket, e.object_key) in read_keys
        for e in normal
    )
    # Occasional typos, deletes (temp cleanup) and night activity.
    assert any(e.action is Action.AUTH and not e.success for e in normal)
    assert sum(e.action is Action.DELETE for e in normal) > 50
    assert any(e.object_key and e.object_key.startswith("tmp/") for e in normal
               if e.action is Action.DELETE)
    assert sum(e.timestamp.hour < 6 or e.timestamp.hour >= 22 for e in normal) > 1000


def test_backup_job_reads_many_objects_at_night(dataset: list[AccessEvent]) -> None:
    normal = [e for e in dataset if e.label is AttackType.NORMAL]
    night_reads = Counter(
        e.principal for e in normal if e.action is Action.READ and 0 <= e.timestamp.hour < 5
    )
    principal, count = night_reads.most_common(1)[0]
    assert count >= 500
    distinct = {e.object_key for e in normal if e.principal == principal}
    assert len(distinct) >= 400


def test_users_change_ips_and_some_travel(normal_ctx) -> None:
    normal, ctx = normal_ctx
    ips: dict[str, set[str]] = {}
    countries: dict[str, set[str | None]] = {}
    for e in normal:
        ips.setdefault(e.principal, set()).add(e.source_ip)
        countries.setdefault(e.principal, set()).add(e.country)
    humans = [u.principal for u in ctx.users if not u.is_service]
    assert sum(len(ips.get(p, ())) > 1 for p in humans) >= len(humans) // 3
    assert any(len(countries.get(p, ())) > 1 for p in humans)  # legit travel
    # Shared office NAT: several principals behind one address.
    per_ip = Counter(ip for p in humans for ip in ips.get(p, ()))
    assert per_ip.most_common(1)[0][1] >= 3


# ---------------------------------------------------------------------------- scenarios
def test_every_scenario_is_registered() -> None:
    assert set(ATTACK_SCENARIOS) == set(ATTACKS)


@pytest.mark.parametrize("attack", ATTACKS)
def test_scenarios_are_labelled_and_chronological(attack: AttackType, normal_ctx) -> None:
    _, ctx = normal_ctx
    at = ctx.window_start + timedelta(hours=14)
    for session in _sessions(attack, ctx, n=6):
        assert session
        assert all(e.label is attack for e in session)
        stamps = [e.timestamp for e in session]
        assert stamps == sorted(stamps)
        if attack is AttackType.DATA_EXFILTRATION and stamps[0] < at:
            # "prime then wait": one request from the attacker's location 1-3 h earlier
            assert at - stamps[0] <= timedelta(hours=3)
            assert stamps[1] >= at and stamps[1] - stamps[0] > timedelta(hours=1)
        else:
            assert stamps[0] >= at
        assert all(e.timestamp.tzinfo is not None for e in session)


def test_brute_force_signature(normal_ctx) -> None:
    _, ctx = normal_ctx
    known = {u.principal for u in ctx.users}
    for session in _sessions(AttackType.BRUTE_FORCE, ctx):
        failures = [e for e in session if e.action is Action.AUTH]
        assert len(failures) >= 25
        assert all(not e.success for e in failures)
        assert len({e.source_ip for e in session}) == 1
        # Optional final success uses a real key, strictly after the failures.
        successes = [e for e in session if e.success]
        if successes:
            assert successes[0].timestamp >= failures[-1].timestamp
            assert {e.principal for e in successes} <= known
    stuffing = [s for s in _sessions(AttackType.BRUTE_FORCE, ctx, 20)
                if len({e.principal for e in s}) > 10]
    assert stuffing, "credential stuffing variant (many principals from one IP) expected"


def test_exfiltration_signature(normal_ctx) -> None:
    _, ctx = normal_ctx
    slow = 0
    for session in _sessions(AttackType.DATA_EXFILTRATION, ctx, 16):
        principal = session[0].principal
        victim = _user(ctx, principal)
        assert {e.principal for e in session} == {principal}
        ip = session[0].source_ip
        assert ip not in victim.ips
        reads = [e for e in session if e.action is Action.READ]
        assert len({e.object_key for e in reads}) >= 25
        assert sum(e.bytes_transferred for e in reads) > 10_000_000
        duration = (session[-1].timestamp - session[0].timestamp).total_seconds()
        if len(reads) / max(duration, 1) < 0.2:
            slow += 1
    assert slow >= 1  # low-and-slow variant exists


def test_enumeration_signature(normal_ctx) -> None:
    _, ctx = normal_ctx
    for session in _sessions(AttackType.ENUMERATION, ctx):
        assert len(session) >= 50
        lists = sum(e.action is Action.LIST for e in session)
        assert lists / len(session) > 0.35
        assert sum(not e.success for e in session) / len(session) > 0.2
        assert len({e.bucket for e in session if e.action is Action.LIST}) >= 5
        small = [e for e in session if e.action is Action.READ]
        assert all(e.bytes_transferred <= 512 for e in small)


def test_ransomware_signature(normal_ctx) -> None:
    _, ctx = normal_ctx
    for session in _sessions(AttackType.RANSOMWARE, ctx):
        principals = {e.principal for e in session}
        assert len(principals) == 1
        read: set[tuple[str, str | None]] = set()
        writes = 0
        for e in session:
            if e.action is Action.READ:
                read.add((e.bucket, e.object_key))
            elif e.action is Action.WRITE:
                writes += 1
                assert e.payload_entropy is not None and 7.9 <= e.payload_entropy <= 8.0
                assert (e.bucket, e.object_key) in read, "ransomware overwrites what it read"
        assert writes >= 20


def test_mass_deletion_signature(normal_ctx) -> None:
    _, ctx = normal_ctx
    for session in _sessions(AttackType.MASS_DELETION, ctx):
        deletes = [e for e in session if e.action is Action.DELETE]
        assert len(deletes) >= 40
        assert len({(e.bucket, e.object_key) for e in deletes}) == len(deletes)
        reads = [e for e in session if e.action is Action.READ]
        if reads:  # diluted variant: cheap reads interleaved to keep the delete ratio low
            assert 2 * len(deletes) <= len(reads) <= 4 * len(deletes)
        else:
            assert len(deletes) / len(session) > 0.85
        assert len({e.principal for e in session}) == 1


def test_scenarios_include_evasive_variants(normal_ctx) -> None:
    _, ctx = normal_ctx
    at = ctx.window_start + timedelta(hours=14)
    exfil = _sessions(AttackType.DATA_EXFILTRATION, ctx, n=20)
    assert any(s[0].timestamp < at for s in exfil), "no 'prime then wait' exfiltration"
    deletion = _sessions(AttackType.MASS_DELETION, ctx, n=20)
    assert any(any(e.action is Action.READ for e in s) for s in deletion), "no diluted deletion"


def test_credential_misuse_signature(normal_ctx, dataset: list[AccessEvent]) -> None:
    _, ctx = normal_ctx
    for session in _sessions(AttackType.CREDENTIAL_MISUSE, ctx):
        victim = _user(ctx, session[0].principal)
        assert 8 <= len(session) <= 60
        assert all(e.success for e in session)
        countries = {e.country for e in session}
        assert len(countries) == 1
        (country,) = countries
        assert country is not None and country not in victim.countries
        assert session[0].source_ip not in victim.ips
    misuse = [e for e in dataset if e.label is AttackType.CREDENTIAL_MISUSE]
    off = sum(e.timestamp.hour >= 22 or e.timestamp.hour < 6 for e in misuse)
    assert off / len(misuse) > 0.7


# ------------------------------------------------------------------------- live demo
def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


class FakeGateway:
    """A tiny in-memory stand-in for the gateway's HTTP contract."""

    def __init__(self, *, block_after: int | None = 8, admin_status: int = 201,
                 revoke_instead: bool = False) -> None:
        self.block_after = block_after
        self.admin_status = admin_status
        self.revoke_instead = revoke_instead
        self.keys: dict[str, str] = {}  # api_key -> key_id
        self.revoked: set[str] = set()
        self.objects: dict[tuple[str, str], bytes] = {}
        self.buckets: set[str] = set()
        self.suspicious: Counter[str] = Counter()
        self.banned: set[str] = set()
        self.log: list[tuple[str, str, str, str | None, bytes]] = []  # method, path, ip, key, body

    def _key(self, request: httpx.Request) -> str | None:
        auth = request.headers.get("authorization", "")
        if auth.startswith("Bearer "):
            return auth[7:]
        return request.headers.get("x-api-key")

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        ip = request.headers.get("x-forwarded-for", "?")
        country = request.headers.get("x-geo-country")
        key = self._key(request)
        self.log.append((request.method, path, ip, key, request.content))
        if path == "/healthz":
            return httpx.Response(200, json={"status": "ok", "models_ready": True,
                                             "storage": "memory"})
        if path.startswith("/admin/"):
            if request.headers.get("x-admin-token") != "s3cret":
                return httpx.Response(401, json={"error": "authentication required"})
            if self.admin_status != 201:
                return httpx.Response(self.admin_status, json={"error": "admin disabled"})
            body = json.loads(request.content)
            kid = f"{len(self.keys):012x}"
            api_key = f"jym_{kid}_{'x' * 43}"
            self.keys[api_key] = kid
            return httpx.Response(201, json={"key_id": kid, "api_key": api_key,
                                             "name": body["name"]})
        if ip in self.banned:
            return httpx.Response(403, json={"error": "request blocked by security policy",
                                             "event_id": "e"})
        kid = self.keys.get(key or "")
        if kid is not None and kid in self.revoked:
            return httpx.Response(401, json={"error": "authentication required"})
        suspicious = kid is None or country not in ("TR", "DE")
        if suspicious and self.block_after is not None:
            self.suspicious[ip] += 1
            if self.suspicious[ip] >= self.block_after:
                if self.revoke_instead and kid is not None:
                    self.revoked.add(kid)
                    return httpx.Response(401, json={"error": "authentication required"})
                self.banned.add(ip)
                return httpx.Response(403, json={"error": "request blocked by security policy",
                                                 "event_id": "e"})
        if kid is None:
            return httpx.Response(401, json={"error": "authentication required"})
        parts = path.split("/")  # ['', 'v1', 'buckets', bucket, 'objects', key...]
        bucket = parts[3]
        if len(parts) == 4 and request.method == "PUT":
            self.buckets.add(bucket)
            return httpx.Response(201, json={"bucket": bucket})
        if bucket not in self.buckets:
            return httpx.Response(404, json={"error": "not found"})
        if len(parts) == 5:
            prefix = request.url.params.get("prefix", "")
            objs = [{"key": k, "size": len(v), "last_modified": "2026-01-01T00:00:00Z"}
                    for (b, k), v in self.objects.items() if b == bucket and k.startswith(prefix)]
            return httpx.Response(200, json={"objects": objs})
        obj_key = "/".join(parts[5:])
        if request.method == "PUT":
            self.objects[(bucket, obj_key)] = request.content
            return httpx.Response(201, json={"bucket": bucket, "key": obj_key,
                                             "size": len(request.content)})
        if (bucket, obj_key) not in self.objects:
            return httpx.Response(404, json={"error": "not found"})
        if request.method == "GET":
            return httpx.Response(200, content=self.objects[(bucket, obj_key)])
        del self.objects[(bucket, obj_key)]
        return httpx.Response(204)


def _demo(gw: FakeGateway, **kwargs) -> dict:
    return run_live_demo("http://gateway.test", "s3cret", pace=0.0, seed=1,
                         transport=httpx.MockTransport(gw), **kwargs)


def test_live_demo_blocking_gateway() -> None:
    gw = FakeGateway(block_after=8)
    report = _demo(gw)
    json.dumps(report)  # serialisable
    assert report["ok"] is True and report["error"] is None
    assert set(report["scenarios"]) == {a.value for a in ATTACKS}
    assert report["normal"]["wrongly_blocked"] == 0
    assert report["normal"]["requests_sent"] >= 60
    assert report["setup"]["objects_uploaded"] >= 25
    for name, result in report["scenarios"].items():
        assert result["blocked"] is True, name
        assert result["first_block_at_request"] == result["requests_sent"] <= 8, name
        assert sum(result["status_counts"].values()) == result["requests_sent"]
        assert result["status_counts"].get("403") == 1
    ips = [r["attacker_ip"] for r in report["scenarios"].values()]
    assert len(set(ips)) == len(ips)  # a distinct attacker address per scenario
    assert report["summary"]["scenarios_blocked"] == len(ATTACKS)


def test_live_demo_permissive_gateway_respects_budgets() -> None:
    gw = FakeGateway(block_after=None)
    report = _demo(gw)
    assert report["ok"] is True
    for attack in ATTACKS:
        result = report["scenarios"][attack.value]
        assert result["blocked"] is False
        assert result["first_block_at_request"] is None
        assert result["requests_sent"] == SCENARIO_BUDGETS[attack]
    assert report["scenarios"]["brute_force"]["status_counts"] == {
        "401": SCENARIO_BUDGETS[AttackType.BRUTE_FORCE]
    }


def test_live_demo_ransomware_and_brute_force_payloads() -> None:
    gw = FakeGateway(block_after=None)
    report = _demo(gw, scenarios=["ransomware", "brute_force"])
    assert set(report["scenarios"]) == {"ransomware", "brute_force"}
    rw_ip = report["scenarios"]["ransomware"]["attacker_ip"]
    rw = [entry for entry in gw.log if entry[2] == rw_ip]
    read: set[str] = set()
    puts = 0
    for method, path, _, _, body in rw:
        if method == "GET":
            read.add(path)
        elif method == "PUT":
            puts += 1
            assert path in read
            assert len(body) >= 16_384 and _entropy(body) >= 7.9
    assert puts >= 20
    bf_ip = report["scenarios"]["brute_force"]["attacker_ip"]
    bf_keys = {entry[3] for entry in gw.log if entry[2] == bf_ip}
    assert bf_keys and not (bf_keys & set(gw.keys))  # never a valid key


def test_live_demo_revoked_key_counts_as_block_and_rotates_victims() -> None:
    gw = FakeGateway(block_after=5, revoke_instead=True)
    report = _demo(gw, scenarios=["data_exfiltration", "mass_deletion", "credential_misuse",
                                  "ransomware"])
    victims = [r["compromised_key_id"] for r in report["scenarios"].values()]
    assert all(r["blocked"] for r in report["scenarios"].values())
    assert all(r["status_counts"].get("401") == 1 for r in report["scenarios"].values())
    assert len(set(victims)) == len(victims)  # a burned key is never reused
    assert report["normal"]["wrongly_blocked"] == 0


def test_live_demo_admin_disabled_is_reported() -> None:
    report = _demo(FakeGateway(admin_status=503))
    assert report["ok"] is False
    assert "503" in report["error"]
    assert report["scenarios"] == {}


def test_live_demo_wrong_admin_token() -> None:
    report = run_live_demo("http://gateway.test", "wrong", pace=0.0, seed=1,
                           transport=httpx.MockTransport(FakeGateway()))
    assert report["ok"] is False and "401" in report["error"]


def test_live_demo_unreachable_gateway_never_raises() -> None:
    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    t0 = time.perf_counter()
    report = run_live_demo("http://gateway.test", "s3cret", pace=0.0, seed=1,
                           transport=httpx.MockTransport(down))
    assert report["ok"] is False and "unreachable" in report["error"]
    assert time.perf_counter() - t0 < 5


def test_live_demo_gateway_dies_mid_scenario() -> None:
    gw = FakeGateway(block_after=None)
    calls = {"n": 0}

    def flaky(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] > 120:
            raise httpx.ReadTimeout("timed out", request=request)
        return gw(request)

    report = run_live_demo("http://gateway.test", "s3cret", pace=0.0, seed=1,
                           transport=httpx.MockTransport(flaky))
    assert report["ok"] is True
    errored = [r for r in report["scenarios"].values() if r["error"]]
    assert errored and all(r["status_counts"].get("transport_error") for r in errored)


@pytest.mark.parametrize(
    "kwargs",
    [{"base_url": "gateway:8080"}, {"admin_token": ""}, {"scenarios": ["normal"]},
     {"scenarios": ["teleport"]}, {"timeout": 0}],
)
def test_live_demo_rejects_bad_arguments(kwargs: dict) -> None:
    args = {"base_url": "http://gateway.test", "admin_token": "s3cret"} | kwargs
    with pytest.raises(ValueError):
        run_live_demo(**args, transport=httpx.MockTransport(FakeGateway()))
