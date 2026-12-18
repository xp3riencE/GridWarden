"""Synthetic, labelled object-storage traffic used to train and evaluate the AI.

``generate_dataset`` simulates a small organisation in front of the gateway:

* human principals (readers, writers, developers, media teams) with home IPs, a
  shared office NAT, a home country, a working-hours pattern (some on night
  shift) and their own working set of objects;
* service accounts: a nightly backup job, hourly ETL jobs, desktop sync clients
  and an application backend that runs 24/7.

It deliberately contains *hard negatives* so a model cannot learn shortcuts:
the backup job reads thousands of objects at night, ETL writes many high-entropy
compressed objects, media teams upload images (~7.6-7.97 bits/byte), people edit
office files in place, delete a handful of temp files, mistype their key, travel,
get a new IP from their ISP, and sync clients occasionally re-list everything.

Attack sessions from :mod:`.scenarios` are then injected at random times. The
whole dataset is a pure function of ``seed`` (no global random state, no clock).
"""

from __future__ import annotations

import contextlib
import heapq
import logging
import math
import random
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from ..models import AccessEvent, Action, AttackType
from .scenarios import (
    ATTACK_SCENARIOS,
    CONTENT_KINDS,
    IpAllocator,
    ScenarioContext,
    StoredObject,
    UserProfile,
    make_event,
    new_key_id,
    sample_entropy,
    sample_size,
    utc,
)

__all__ = ["DEFAULT_START", "default_attacks_per_type", "generate_dataset", "simulate_normal"]

logger = logging.getLogger(__name__)

DEFAULT_START = datetime(2025, 3, 3, tzinfo=UTC)  # a Monday, 00:00 UTC
# Namespace of every per-stream random seed. Deliberately frozen at its v0.1.0 value
# (from the project's former name, JyuneslyMer): changing it would change every generated
# dataset, and with it the trained models and the published evaluation numbers.
RNG_NAMESPACE = "jym"
MAX_HOURS = 24.0 * 60
MAX_USERS = 10_000
MAX_ATTACKS_PER_TYPE = 1_000

NORMAL = AttackType.NORMAL
_ACTIONS = (Action.READ, Action.WRITE, Action.DELETE, Action.LIST)

# -------------------------------------------------------------------------------- namespace


@dataclass(frozen=True, slots=True)
class _BucketSpec:
    name: str
    prefixes: tuple[str, ...]
    kinds: dict[str, float]
    objects: tuple[int, int]
    stems: tuple[str, ...]


_BUCKETS: tuple[_BucketSpec, ...] = (
    _BucketSpec("finance-reports", ("reports/{y}/q{q}/", "invoices/{y}/{m:02d}/", "budget/{y}/"),
                {"office": 0.45, "pdf": 0.35, "csv": 0.2}, (400, 900),
                ("report", "invoice", "summary", "forecast", "ledger")),
    _BucketSpec("hr-records", ("employees/", "contracts/{y}/", "payroll/{y}/{m:02d}/"),
                {"pdf": 0.5, "office": 0.3, "text": 0.2}, (250, 600),
                ("contract", "payslip", "review", "profile", "offer")),
    _BucketSpec("engineering", ("src/", "docs/", "builds/{y}/{m:02d}/", "config/"),
                {"text": 0.35, "json": 0.25, "archive": 0.15, "log": 0.25}, (500, 1100),
                ("module", "design", "build", "service", "notes")),
    _BucketSpec("media-assets", ("images/{y}/", "campaigns/{y}/", "thumbnails/"),
                {"image": 0.85, "office": 0.15}, (400, 900),
                ("banner", "photo", "product", "hero", "logo")),
    _BucketSpec("customer-data", ("exports/{y}/{m:02d}/", "crm/", "tickets/{y}/"),
                {"csv": 0.45, "json": 0.35, "pdf": 0.2}, (400, 900),
                ("export", "customer", "ticket", "segment", "contact")),
    _BucketSpec("app-logs", ("ingest/{y}/{m:02d}/{d:02d}/",), {"log": 1.0}, (250, 600),
                ("access", "app", "audit", "worker")),
    _BucketSpec("analytics-lake", ("warehouse/events/", "warehouse/orders/"),
                {"parquet": 1.0}, (120, 300), ("part",)),
    _BucketSpec("app-state", ("sessions/", "cache/", "config/"), {"json": 1.0}, (120, 300),
                ("session", "cache", "flag", "state")),
    _BucketSpec("backups-archive", ("nightly/",), {"archive": 1.0}, (10, 40), ("snapshot",)),
)

# ----------------------------------------------------------------------------- human roles


@dataclass(frozen=True, slots=True)
class _RoleSpec:
    action_weights: tuple[float, float, float, float]  # read, write, delete, list
    buckets: tuple[str, ...]
    write_kinds: tuple[str, ...]
    overwrite_prob: float  # share of writes that edit an existing object in place
    sessions_per_hour: tuple[float, float]
    mean_actions: tuple[float, float]
    mean_gap: tuple[float, float]  # seconds between actions inside a session
    agents: tuple[str, ...]


_DESKTOP_AGENTS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/121.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2) AppleWebKit/605.1.15 Safari/605.1.15",
    "Cyberduck/8.7.2 (Windows 10/10.0) (x86_64)",
    "rclone/v1.66.0",
)
_DEV_AGENTS = (
    "Boto3/1.34.30 md/Botocore#1.34.30 Python/3.12.1 Linux/6.5.0",
    "aws-cli/2.15.17 Python/3.11.6 Darwin/23.2.0",
    "aws-sdk-go-v2/1.24.1 os/linux lang/go#1.21.6",
)

_ROLES: dict[str, _RoleSpec] = {
    "reader": _RoleSpec((0.70, 0.06, 0.02, 0.22),
                        ("finance-reports", "customer-data", "hr-records"),
                        ("text", "csv", "office"), 0.2, (2.5, 5.0), (5, 14), (5, 25),
                        _DESKTOP_AGENTS),
    "writer": _RoleSpec((0.40, 0.42, 0.06, 0.12),
                        ("finance-reports", "hr-records", "customer-data"),
                        ("office", "pdf", "csv", "text"), 0.45, (2.0, 4.5), (5, 12), (8, 40),
                        _DESKTOP_AGENTS),
    "mixed": _RoleSpec((0.52, 0.25, 0.05, 0.18), ("engineering", "app-logs", "customer-data"),
                       ("text", "json", "archive", "log"), 0.3, (3.0, 6.0), (6, 16), (3, 20),
                       _DEV_AGENTS),
    "media": _RoleSpec((0.30, 0.52, 0.06, 0.12), ("media-assets",),
                       ("image", "image", "image", "office"), 0.06, (2.0, 4.0), (5, 12),
                       (6, 30), _DESKTOP_AGENTS),
}
_ROLE_MIX = (("reader", 0.38), ("writer", 0.25), ("mixed", 0.25), ("media", 0.12))

_HOME_COUNTRIES = (("TR", 0.7), ("DE", 0.1), ("US", 0.08), ("NL", 0.06), ("GB", 0.06))
_WORK_START_UTC = {"TR": 6.0, "DE": 7.0, "NL": 7.0, "GB": 8.0, "US": 13.5, "FR": 7.0}
_TRAVEL_COUNTRIES = ("DE", "NL", "GB", "US", "FR")
_DATACENTER_COUNTRIES = ("DE", "NL", "TR")


# --------------------------------------------------------------------------------- personas
@dataclass(slots=True)
class _Persona:
    profile: UserProfile
    rng: random.Random
    role: _RoleSpec | None = None
    sessions_per_hour: float = 0.0
    mean_actions: float = 0.0
    mean_gap: float = 0.0
    working_set: list[StoredObject] = field(default_factory=list)
    created: list[StoredObject] = field(default_factory=list)
    office_ips: list[str] = field(default_factory=list)
    travel: tuple[float, float, str, str] | None = None  # (from_ts, to_ts, country, ip)
    params: dict[str, float] = field(default_factory=dict)


@dataclass(slots=True)
class _World:
    start: datetime
    end: datetime
    year: int
    ips: IpAllocator
    objects: dict[str, list[StoredObject]]
    live: dict[tuple[str, str], StoredObject]
    personas: list[_Persona]
    seq: int = 0

    def add_object(self, obj: StoredObject) -> None:
        key = (obj.bucket, obj.key)
        if key not in self.live:
            self.objects.setdefault(obj.bucket, []).append(obj)
        self.live[key] = obj

    def remove_object(self, obj: StoredObject) -> None:
        if self.live.pop((obj.bucket, obj.key), None) is not None:
            with contextlib.suppress(KeyError, ValueError):
                self.objects[obj.bucket].remove(obj)

    def unique_key(self, bucket: str, key: str) -> str:
        self.seq += 1
        if (bucket, key) not in self.live:
            return key
        stem, dot, ext = key.rpartition(".")
        return f"{stem}-{self.seq:x}.{ext}" if dot else f"{key}-{self.seq:x}"


# ----------------------------------------------------------------------------- math helpers
def _poisson(rng: random.Random, lam: float) -> int:
    if lam <= 0:
        return 0
    if lam < 30:
        limit, k, p = math.exp(-lam), 0, 1.0
        while True:
            p *= rng.random()
            if p <= limit:
                return k
            k += 1
    return max(0, round(rng.gauss(lam, math.sqrt(lam))))


def _geometric(rng: random.Random, mean: float) -> int:
    """Number of failures before a success; ``mean`` is its expectation."""
    if mean <= 0:
        return 0
    p = 1.0 / (mean + 1.0)
    return int(math.log(1.0 - rng.random()) / math.log(1.0 - p))


def _weighted(rng: random.Random, pairs: tuple[tuple[str, float], ...]) -> str:
    names, weights = zip(*pairs, strict=True)
    return rng.choices(names, weights=weights)[0]


def _render_prefix(template: str, rng: random.Random, year: int) -> str:
    return template.format(
        y=year - rng.choice((0, 0, 0, 1)), q=rng.randint(1, 4), m=rng.randint(1, 12),
        d=rng.randint(1, 28),
    )


def _new_object(
    world: _World, rng: random.Random, bucket: str, kind: str, prefix: str | None = None,
    stem: str | None = None,
) -> StoredObject:
    spec = next((b for b in _BUCKETS if b.name == bucket), None)
    if prefix is None:
        prefix = _render_prefix(rng.choice(spec.prefixes), rng, world.year) if spec else ""
    if stem is None:
        stem = rng.choice(spec.stems) if spec else "object"
    ext = CONTENT_KINDS[kind].ext
    key = world.unique_key(bucket, f"{prefix}{stem}-{rng.getrandbits(20):05x}.{ext}")
    return StoredObject(bucket=bucket, key=key, size=sample_size(rng, kind), kind=kind)


# ------------------------------------------------------------------------------ world setup
def _build_world(seed: int, n_users: int, start: datetime, end: datetime) -> _World:
    rng = random.Random(f"{RNG_NAMESPACE}:{seed}:world")
    world = _World(start=start, end=end, year=start.year, ips=IpAllocator(), objects={},
                   live={}, personas=[])
    kinds_rng = random.Random(f"{RNG_NAMESPACE}:{seed}:objects")
    for spec in _BUCKETS:
        names, weights = zip(*spec.kinds.items(), strict=True)
        for _ in range(kinds_rng.randint(*spec.objects)):
            kind = kinds_rng.choices(names, weights=weights)[0]
            world.add_object(_new_object(world, kinds_rng, spec.name, kind))

    used_ids: set[str] = set()

    def key_id() -> str:
        while True:
            kid = new_key_id(rng)
            if kid not in used_ids:
                used_ids.add(kid)
                return kid

    counts = _service_counts(n_users)
    n_humans = n_users - sum(counts.values())
    office_ips: dict[str, list[str]] = {}

    def offices(country: str) -> list[str]:
        if country not in office_ips:
            office_ips[country] = [world.ips.allocate(rng, country)
                                   for _ in range(rng.randint(1, 2))]
        return office_ips[country]

    humans: list[_Persona] = []
    for i in range(n_humans):
        prng = random.Random(f"{RNG_NAMESPACE}:{seed}:user:{i}")
        role_name = _weighted(prng, _ROLE_MIX)
        role = _ROLES[role_name]
        country = _weighted(prng, _HOME_COUNTRIES)
        ips = [world.ips.allocate(prng, country) for _ in range(prng.randint(1, 3))]
        persona_offices: list[str] = []
        if prng.random() < 0.65:
            persona_offices = [prng.choice(offices(country))]
            ips.insert(0, persona_offices[0])
        night = prng.random() < 0.1
        work_start = (prng.uniform(20.5, 23.0) if night
                      else _WORK_START_UTC[country] + prng.uniform(-1.0, 1.5)) % 24
        buckets = list(dict.fromkeys(prng.sample(role.buckets, k=min(len(role.buckets),
                                                                       prng.randint(1, 2)))))
        profile = UserProfile(
            principal=key_id(), name=f"{role_name}-{i:02d}", role=role_name, country=country,
            ips=ips, user_agent=prng.choice(role.agents), buckets=buckets,
            work_start=work_start, work_hours=prng.uniform(7.5, 10.0), night_shift=night,
            countries={country},
        )
        pool = [o for b in buckets for o in world.objects.get(b, [])]
        persona = _Persona(
            profile=profile, rng=prng, role=role,
            sessions_per_hour=prng.uniform(*role.sessions_per_hour),
            mean_actions=prng.uniform(*role.mean_actions),
            mean_gap=prng.uniform(*role.mean_gap),
            working_set=prng.sample(pool, k=min(len(pool), prng.randint(30, 120))),
            office_ips=persona_offices,
        )
        humans.append(persona)

    # A few people travel during the window and keep working normally from abroad.
    n_travel = max(1, round(n_humans * 0.05)) if n_humans >= 8 else 0
    span = end.timestamp() - start.timestamp()
    for persona in rng.sample(humans, k=n_travel):
        p = persona.profile
        country = rng.choice([c for c in _TRAVEL_COUNTRIES if c != p.country])
        t0 = start.timestamp() + rng.uniform(0.2, 0.6) * span
        persona.travel = (t0, end.timestamp(), country, world.ips.allocate(rng, country))
        p.countries.add(country)

    services: list[_Persona] = []
    for role_name, count in counts.items():
        for j in range(count):
            prng = random.Random(f"{RNG_NAMESPACE}:{seed}:svc:{role_name}:{j}")
            services.append(_make_service(world, prng, role_name, j, key_id(), offices))

    world.personas = humans + services
    return world


def _service_counts(n_users: int) -> dict[str, int]:
    if n_users < 4:
        return {}
    if n_users < 10:
        return {"backup": 1, "etl": 1, "sync": int(n_users >= 6), "app": int(n_users >= 8)}
    return {
        "backup": max(1, round(n_users / 20)),
        "etl": max(1, round(n_users / 20)),
        "sync": max(1, round(n_users / 14)),
        "app": max(1, round(n_users / 14)),
    }


def _make_service(
    world: _World, rng: random.Random, role: str, index: int, principal: str,
    offices: Callable[[str], list[str]],
) -> _Persona:
    if role == "sync":
        country = "TR" if index % 2 == 0 else rng.choice(("DE", "NL", "GB"))
        ips = list(offices(country))
        agent = "gw-sync/2.3.1 (Windows NT 10.0; Win64)"
        buckets = ["finance-reports", "hr-records", "customer-data"]
    else:
        country = rng.choice(_DATACENTER_COUNTRIES)
        ips = [world.ips.allocate(rng, country) for _ in range(1 if role == "backup" else 2)]
        agent = {
            "backup": "gw-backup-agent/1.4.2 Boto3/1.34.30 Python/3.12.1",
            "etl": "spark/3.5.0 hadoop-aws/3.3.4 aws-sdk-java/1.12.367",
            "app": "app-backend/5.2.0 aws-sdk-go-v2/1.24.1",
        }[role]
        buckets = {
            "backup": [b.name for b in _BUCKETS],
            "etl": ["app-logs", "analytics-lake"],
            "app": ["app-state"],
        }[role]
    profile = UserProfile(
        principal=principal, name=f"svc-{role}-{index}", role=role, country=country, ips=ips,
        user_agent=agent, buckets=buckets, work_start=0.0, work_hours=24.0, is_service=True,
        countries={country},
    )
    persona = _Persona(profile=profile, rng=rng, office_ips=list(ips))
    if role == "backup":
        persona.params = {"run_hour": rng.uniform(0.5, 3.0), "objects": rng.randint(900, 2500),
                          "gap": rng.uniform(0.25, 1.0)}
    elif role == "etl":
        persona.params = {"minute": rng.uniform(0, 60), "reads": rng.randint(5, 20),
                          "writes": rng.randint(15, 50)}
    elif role == "sync":
        persona.params = {"cycle": rng.uniform(4.0, 10.0), "local_start": rng.uniform(5.0, 7.0)}
    else:
        persona.params = {"rate": rng.uniform(70.0, 140.0)}
        persona.working_set = list(world.objects.get("app-state", []))
    return persona


# ------------------------------------------------------------------------------- scheduling
def _human_activity(p: UserProfile, ts: datetime) -> float:
    hour = ts.hour + ts.minute / 60.0
    rel = (hour - p.work_start) % 24.0
    if rel < p.work_hours:
        level = 0.55 if abs(rel - p.work_hours / 2) < 0.5 else 1.0  # lunch dip
    elif rel < p.work_hours + 1.5 or rel > 23.0:
        level = 0.2  # early start / working late
    else:
        level = 0.015  # the occasional late-night check
    if ts.weekday() >= 5:
        level *= 0.12
    return level


Schedule = list[tuple[float, int, int, str]]  # (posix ts, tiebreak, persona index, session kind)


def _schedule(world: _World) -> Schedule:
    start, end = world.start.timestamp(), world.end.timestamp()
    out: Schedule = []
    slot = 900.0
    for idx, persona in enumerate(world.personas):
        rng, p = persona.rng, persona.profile
        if not p.is_service:
            t = start
            while t < end:
                t1 = min(end, t + slot)
                mid = datetime.fromtimestamp((t + t1) / 2, UTC)
                lam = persona.sessions_per_hour * _human_activity(p, mid) * (t1 - t) / 3600.0
                for _ in range(_poisson(rng, lam)):
                    out.append((rng.uniform(t, t1), rng.getrandbits(32), idx, "human"))
                t = t1
        elif p.role == "backup":
            day = world.start.replace(hour=0, minute=0, second=0, microsecond=0)
            while day.timestamp() < end:
                ts = day.timestamp() + persona.params["run_hour"] * 3600 + rng.uniform(-600, 600)
                if start <= ts < end:
                    out.append((ts, rng.getrandbits(32), idx, "backup"))
                day += timedelta(days=1)
        elif p.role == "etl":
            hour = world.start.replace(minute=0, second=0, microsecond=0)
            while hour.timestamp() < end:
                ts = hour.timestamp() + persona.params["minute"] * 60 + rng.uniform(-180, 180)
                if start <= ts < end:
                    out.append((ts, rng.getrandbits(32), idx, "etl"))
                hour += timedelta(hours=1)
        elif p.role == "sync":
            t = start + rng.uniform(0, 300)
            while t < end:
                out.append((t, rng.getrandbits(32), idx, "sync"))
                local = (datetime.fromtimestamp(t, UTC).hour + _tz_offset(p.country)) % 24
                busy = persona.params["local_start"] <= local < 21
                cycle = persona.params["cycle"] if busy else rng.uniform(30.0, 60.0)
                t += cycle * 60 * rng.uniform(0.7, 1.3)
        else:  # app backend: one request per arrival, mild diurnal swing
            t = start
            rate = persona.params["rate"]
            while t < end:
                hour = datetime.fromtimestamp(t, UTC).hour
                swing = 1.0 + 0.5 * math.sin(2 * math.pi * (hour - 6) / 24.0)
                t += rng.expovariate(rate * swing / 3600.0)
                if t < end:
                    out.append((t, rng.getrandbits(32), idx, "app"))
    out.sort()
    return out


def _tz_offset(country: str) -> int:
    return {"TR": 3, "DE": 1, "NL": 1, "GB": 0, "FR": 1, "US": -5}.get(country, 0)


# ------------------------------------------------------------------------------- sessions
class _Emitter:
    """Collects benign events of one session with a running clock."""

    def __init__(self, persona: _Persona, t0: float, ip: str, country: str) -> None:
        self.persona = persona
        self.t = t0
        self.ip = ip
        self.country = country
        self.events: list[AccessEvent] = []

    def advance(self, mean_gap: float, min_gap: float = 0.05) -> None:
        self.t += min_gap + self.persona.rng.expovariate(1.0 / max(mean_gap, 1e-3))

    def emit(self, action: Action, bucket: str = "", key: str | None = None, nbytes: int = 0,
             *, success: bool = True, entropy: float | None = None,
             principal: str | None = None) -> None:
        p = self.persona.profile
        self.events.append(make_event(
            self.persona.rng, datetime.fromtimestamp(self.t, UTC),
            principal=principal or p.principal, ip=self.ip, action=action, label=NORMAL,
            country=self.country, bucket=bucket, key=key, nbytes=nbytes, success=success,
            entropy=entropy, user_agent=p.user_agent,
        ))


def _session_origin(world: _World, persona: _Persona, t0: float) -> tuple[str, str]:
    rng, p = persona.rng, persona.profile
    if persona.travel and persona.travel[0] <= t0 < persona.travel[1]:
        return persona.travel[3], persona.travel[2]
    if rng.random() < 0.025:
        # New address from the home ISP (DHCP renewal, mobile hotspot, ...).
        ip = world.ips.allocate(rng, p.country)
        if rng.random() < 0.5:
            p.ips.append(ip)
        return ip, p.country
    weights = [3.0 if i == 0 else 1.0 for i in range(len(p.ips))]
    return rng.choices(p.ips, weights=weights)[0], p.country


def _read(world: _World, em: _Emitter, obj: StoredObject) -> None:
    rng = em.persona.rng
    if (obj.bucket, obj.key) not in world.live or rng.random() < 0.004:
        em.emit(Action.READ, obj.bucket, obj.key, success=False)  # stale link -> 404
    else:
        em.emit(Action.READ, obj.bucket, obj.key, obj.size)


def _human_session(world: _World, persona: _Persona, t0: float) -> list[AccessEvent]:
    rng, p, role = persona.rng, persona.profile, persona.role
    assert role is not None
    ip, country = _session_origin(world, persona, t0)
    em = _Emitter(persona, t0, ip, country)
    if rng.random() < 0.015:
        # Typo in the key or a stale one in a config file, then the right one.
        for _ in range(rng.randint(1, 2)):
            em.emit(Action.AUTH, rng.choice(p.buckets), success=False,
                    principal=p.principal if rng.random() < 0.6 else "anonymous")
            em.advance(6.0, 1.0)
    read_now: set[str] = set()
    for _ in range(1 + _geometric(rng, persona.mean_actions - 1)):
        action = rng.choices(_ACTIONS, weights=role.action_weights)[0]
        if action is Action.READ:
            pool = persona.working_set if persona.working_set and rng.random() < 0.8 else \
                world.objects.get(rng.choice(p.buckets), [])
            if pool:
                obj = rng.choice(pool)
                _read(world, em, obj)
                read_now.add(obj.key)
        elif action is Action.WRITE:
            if persona.working_set and rng.random() < role.overwrite_prob:
                obj = rng.choice(persona.working_set)  # open, edit, save in place
                if obj.key not in read_now:
                    _read(world, em, obj)
                    read_now.add(obj.key)
                    em.advance(persona.mean_gap * 2)
                obj.size = max(64, int(obj.size * rng.uniform(0.9, 1.15)))
                world.add_object(obj)
                em.emit(Action.WRITE, obj.bucket, obj.key, obj.size,
                        entropy=sample_entropy(rng, obj.kind))
            else:
                obj = _new_object(world, rng, rng.choice(p.buckets), rng.choice(role.write_kinds))
                world.add_object(obj)
                persona.created.append(obj)
                persona.working_set.append(obj)
                em.emit(Action.WRITE, obj.bucket, obj.key, obj.size,
                        entropy=sample_entropy(rng, obj.kind))
        elif action is Action.DELETE:
            source = persona.created or persona.working_set
            if source:
                obj = source.pop(rng.randrange(len(source)))
                if obj in persona.working_set:
                    persona.working_set.remove(obj)
                world.remove_object(obj)
                em.emit(Action.DELETE, obj.bucket, obj.key)
        else:
            em.emit(Action.LIST, rng.choice(p.buckets))
        em.advance(persona.mean_gap, 0.3)

    if p.role == "mixed" and rng.random() < 0.05:
        # Housekeeping: list the temp prefix and delete a handful of scratch files.
        bucket = rng.choice(p.buckets)
        em.emit(Action.LIST, bucket)
        for _ in range(rng.randint(3, 12)):
            em.advance(1.5, 0.2)
            em.emit(Action.DELETE, bucket, f"tmp/{p.name}/scratch-{rng.getrandbits(24):06x}.tmp")
    return em.events


def _backup_run(world: _World, persona: _Persona, t0: float) -> list[AccessEvent]:
    rng, p = persona.rng, persona.profile
    em = _Emitter(persona, t0, p.ips[0], p.country)
    for bucket in p.buckets:
        em.emit(Action.LIST, bucket)
        em.advance(0.3, 0.05)
    pool = [o for o in world.live.values() if o.bucket != "backups-archive"]
    n = min(len(pool), int(persona.params["objects"] * rng.uniform(0.8, 1.2)))
    for obj in rng.sample(pool, k=n):
        em.emit(Action.READ, obj.bucket, obj.key, obj.size)
        em.advance(persona.params["gap"], 0.05)
    day = datetime.fromtimestamp(t0, UTC).strftime("%Y-%m-%d")
    for part in range(rng.randint(1, 4)):
        obj = _new_object(world, rng, "backups-archive", "archive", prefix=f"nightly/{day}/",
                          stem=f"part-{part:03d}")
        world.add_object(obj)
        em.emit(Action.WRITE, obj.bucket, obj.key, obj.size,
                entropy=round(rng.uniform(7.9, 7.999), 4))
        em.advance(5.0, 1.0)
    return em.events


def _etl_run(world: _World, persona: _Persona, t0: float) -> list[AccessEvent]:
    rng, p = persona.rng, persona.profile
    em = _Emitter(persona, t0, rng.choice(p.ips), p.country)
    em.emit(Action.LIST, "app-logs")
    logs = world.objects.get("app-logs", [])
    for obj in rng.sample(logs, k=min(len(logs), int(persona.params["reads"]))):
        em.advance(1.0, 0.2)
        _read(world, em, obj)
    ts = datetime.fromtimestamp(t0, UTC)
    table = rng.choice(("events", "orders", "sessions"))
    prefix = f"warehouse/{table}/dt={ts:%Y-%m-%d}/hour={ts:%H}/"
    staging: list[StoredObject] = []
    for _ in range(int(persona.params["writes"] * rng.uniform(0.7, 1.3))):
        em.advance(0.8, 0.1)
        obj = _new_object(world, rng, "analytics-lake", "parquet", prefix=prefix, stem="part")
        world.add_object(obj)
        em.emit(Action.WRITE, obj.bucket, obj.key, obj.size,
                entropy=sample_entropy(rng, "parquet"))
    if rng.random() < 0.2:
        # Spark-style staging directory, cleaned up at the end of the job.
        for _ in range(rng.randint(3, 10)):
            em.advance(0.5, 0.1)
            obj = _new_object(world, rng, "analytics-lake", "parquet",
                              prefix=f"_staging/{ts:%Y%m%d%H}/", stem="attempt")
            world.add_object(obj)
            staging.append(obj)
            em.emit(Action.WRITE, obj.bucket, obj.key, obj.size,
                    entropy=sample_entropy(rng, "parquet"))
        for obj in staging:
            em.advance(0.3, 0.05)
            world.remove_object(obj)
            em.emit(Action.DELETE, obj.bucket, obj.key)
    return em.events


def _sync_cycle(world: _World, persona: _Persona, t0: float) -> list[AccessEvent]:
    rng, p = persona.rng, persona.profile
    em = _Emitter(persona, t0, rng.choice(p.ips), p.country)
    lists = rng.randint(2, 6)
    if rng.random() < 0.06:
        lists = rng.randint(25, 90)  # full re-sync after a restart: lists everything
    for _ in range(lists):
        em.emit(Action.LIST, rng.choice(p.buckets))
        em.advance(0.2, 0.05)
    for _ in range(rng.choices((0, 1, 2, 3), weights=(0.5, 0.25, 0.15, 0.1))[0]):
        pool = world.objects.get(rng.choice(p.buckets), [])
        if pool:
            _read(world, em, rng.choice(pool))
            em.advance(0.5, 0.05)
    for _ in range(rng.choices((0, 1, 2), weights=(0.7, 0.2, 0.1))[0]):
        obj = _new_object(world, rng, rng.choice(p.buckets), rng.choice(("office", "pdf", "csv")))
        world.add_object(obj)
        em.emit(Action.WRITE, obj.bucket, obj.key, obj.size, entropy=sample_entropy(rng, obj.kind))
        em.advance(0.5, 0.05)
    return em.events


def _app_op(world: _World, persona: _Persona, t0: float) -> list[AccessEvent]:
    rng, p = persona.rng, persona.profile
    em = _Emitter(persona, t0, rng.choice(p.ips), p.country)
    action = rng.choices(_ACTIONS, weights=(0.58, 0.30, 0.06, 0.06))[0]
    state = persona.working_set
    if action is Action.READ and state:
        _read(world, em, rng.choice(state))
    elif action is Action.WRITE:
        if state and rng.random() < 0.6:
            obj = rng.choice(state)  # update a state document in place
            obj.size = max(64, int(obj.size * rng.uniform(0.8, 1.25)))
        else:
            obj = _new_object(world, rng, "app-state", "json", prefix="sessions/", stem="session")
            state.append(obj)
            persona.created.append(obj)
        world.add_object(obj)
        em.emit(Action.WRITE, obj.bucket, obj.key, obj.size, entropy=sample_entropy(rng, "json"))
    elif action is Action.DELETE and persona.created:
        obj = persona.created.pop(rng.randrange(len(persona.created)))
        if obj in state:
            state.remove(obj)
        world.remove_object(obj)
        em.emit(Action.DELETE, obj.bucket, obj.key)
    else:
        em.emit(Action.LIST, "app-state")
    return em.events


_SESSION_KINDS: dict[str, Callable[[_World, _Persona, float], list[AccessEvent]]] = {
    "human": _human_session,
    "backup": _backup_run,
    "etl": _etl_run,
    "sync": _sync_cycle,
    "app": _app_op,
}


# ---------------------------------------------------------------------------------- attacks
def default_attacks_per_type(hours: float) -> int:
    return max(2, round(3 * hours / 24))


def _attack_start(
    rng: random.Random, attack: AttackType, ctx: ScenarioContext
) -> datetime:
    start, end = ctx.window_start.timestamp(), ctx.window_end.timestamp()
    span = end - start
    lo = start + 0.2 * span
    hi = max(lo, end - min(3600.0, 0.1 * span))
    fallback: datetime | None = None
    for _ in range(200):
        at = datetime.fromtimestamp(rng.uniform(lo, hi), UTC)
        if not ctx.candidates(at):
            continue  # attackers abuse accounts that are actually in use
        if fallback is None:
            fallback = at
        if attack is AttackType.CREDENTIAL_MISUSE and 6 <= at.hour < 22:
            continue  # misuse of stolen keys happens while the owner sleeps
        return at
    return fallback or datetime.fromtimestamp(rng.uniform(lo, hi), UTC)


# ------------------------------------------------------------------------------- public API
def _validate(seed: int, hours: float, n_users: int) -> None:
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise TypeError("seed must be an int")
    if not (isinstance(hours, int | float) and math.isfinite(hours) and 0 < hours <= MAX_HOURS):
        raise ValueError(f"hours must be in (0, {MAX_HOURS}]")
    if isinstance(n_users, bool) or not isinstance(n_users, int) or not 1 <= n_users <= MAX_USERS:
        raise ValueError(f"n_users must be an int in [1, {MAX_USERS}]")


def simulate_normal(
    seed: int = 7,
    start: datetime | None = None,
    hours: float = 24.0,
    n_users: int = 40,
) -> tuple[list[AccessEvent], ScenarioContext]:
    """Benign traffic only (sorted, labelled NORMAL) plus the context attacks are built on."""
    _validate(seed, hours, n_users)
    t_start = utc(start) if start is not None else DEFAULT_START
    t_end = t_start + timedelta(hours=float(hours))
    world = _build_world(seed, n_users, t_start, t_end)

    # Expand sessions in global time order so the shared object namespace evolves consistently.
    end_ts = t_end.timestamp()
    normal: list[AccessEvent] = []
    for ts, _, idx, kind in _schedule(world):
        for ev in _SESSION_KINDS[kind](world, world.personas[idx], ts):
            if ev.timestamp.timestamp() < end_ts:
                normal.append(ev)
    normal.sort(key=_sort_key)

    activity: dict[str, list[float]] = {}
    for ev in normal:
        activity.setdefault(ev.principal, []).append(ev.timestamp.timestamp())
    ctx = ScenarioContext(
        window_start=t_start, window_end=t_end,
        users=[p.profile for p in world.personas],
        objects={b: list(objs) for b, objs in world.objects.items()},
        ips=world.ips, activity=activity,
    )
    return normal, ctx


def generate_dataset(
    seed: int = 7,
    start: datetime | None = None,
    hours: float = 24.0,
    n_users: int = 40,
    attacks_per_type: int | None = None,
) -> list[AccessEvent]:
    """Generate labelled storage traffic: benign behaviour plus injected attack sessions.

    The result is sorted by timestamp, every timestamp is timezone-aware UTC and
    every event carries ``label``. The output depends only on the arguments.
    """
    _validate(seed, hours, n_users)
    if attacks_per_type is None:
        attacks_per_type = default_attacks_per_type(hours)
    if (isinstance(attacks_per_type, bool) or not isinstance(attacks_per_type, int)
            or not 0 <= attacks_per_type <= MAX_ATTACKS_PER_TYPE):
        raise ValueError(f"attacks_per_type must be an int in [0, {MAX_ATTACKS_PER_TYPE}]")

    normal, ctx = simulate_normal(seed, start, hours, n_users)
    attacks: list[AccessEvent] = []
    if ctx.users:
        for attack, scenario in ATTACK_SCENARIOS.items():
            for i in range(attacks_per_type):
                arng = random.Random(f"{RNG_NAMESPACE}:{seed}:attack:{attack.value}:{i}")
                attacks.extend(scenario(arng, _attack_start(arng, attack, ctx), ctx))

    events = list(heapq.merge(normal, sorted(attacks, key=_sort_key), key=_sort_key))
    logger.debug("generated %d events (%d attack) for seed=%s", len(events), len(attacks), seed)
    return events


def _sort_key(ev: AccessEvent) -> tuple[datetime, str]:
    return ev.timestamp, ev.event_id
