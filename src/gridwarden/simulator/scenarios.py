"""Attack scenarios and the shared primitives of the traffic simulator.

Every attack generator has the signature
``(rng: random.Random, start: datetime, ctx: ScenarioContext) -> list[AccessEvent]``
and returns one labelled attack *session* that begins at ``start``. The context
describes the simulated organisation (principals, their IPs and countries, the
objects stored in each bucket and how active each principal already was), so a
scenario can compromise a realistic victim and touch real objects.

Intensity is deliberately varied: some sessions are blatant (hundreds of
requests per minute), others are low-and-slow so the detector has to rely on
behavioural context rather than raw volume.
"""

from __future__ import annotations

import ipaddress
import math
import random
from bisect import bisect_left
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from ..features import MIN_HISTORY
from ..models import AccessEvent, Action, AttackType

__all__ = [
    "ATTACK_SCENARIOS",
    "ATTACKER_COUNTRIES",
    "CONTENT_KINDS",
    "ContentKind",
    "IpAllocator",
    "ScenarioContext",
    "ScenarioGenerator",
    "StoredObject",
    "UserProfile",
    "brute_force",
    "credential_misuse",
    "data_exfiltration",
    "enumeration",
    "make_event",
    "mass_deletion",
    "new_key_id",
    "ransomware",
    "sample_entropy",
    "sample_size",
]

# ----------------------------------------------------------------------------------- geography
# (first octet, second octet range, third octet range). Synthetic but plausible public ranges.
IpBlock = tuple[int, tuple[int, int], tuple[int, int]]

UNKNOWN_COUNTRY = "??"  # internal key for sources without geo information (Tor, anonymisers)

COUNTRY_BLOCKS: dict[str, tuple[IpBlock, ...]] = {
    "TR": ((78, (160, 191), (0, 255)), (88, (224, 255), (0, 255)), (85, (96, 111), (0, 255)),
           (176, (216, 223), (0, 255))),
    "DE": ((84, (128, 191), (0, 255)), (91, (0, 63), (0, 255)), (87, (128, 191), (0, 255))),
    "US": ((24, (0, 255), (0, 255)), (73, (0, 255), (0, 255)), (98, (0, 255), (0, 255))),
    "NL": ((145, (0, 63), (0, 255)), (82, (168, 175), (0, 255)), (83, (80, 95), (0, 255))),
    "GB": ((81, (96, 111), (0, 255)), (86, (128, 191), (0, 255)), (90, (192, 255), (0, 255))),
    "FR": ((90, (0, 63), (0, 255)), (82, (64, 127), (0, 255))),
    "RU": ((5, (128, 191), (0, 255)), (178, (64, 95), (0, 255)), (95, (24, 31), (0, 255))),
    "CN": ((36, (96, 127), (0, 255)), (116, (0, 63), (0, 255)), (220, (160, 191), (0, 255))),
    "KP": ((175, (45, 45), (176, 179)),),
    "BR": ((177, (0, 127), (0, 255)), (187, (0, 127), (0, 255)), (189, (0, 127), (0, 255))),
    "NG": ((105, (112, 127), (0, 255)), (197, (210, 211), (0, 255)), (102, (88, 91), (0, 255))),
    UNKNOWN_COUNTRY: ((185, (220, 220), (100, 103)), (23, (129, 129), (64, 64)),
                      (45, (153, 154), (160, 175))),
}

# Where attackers come from; ``None`` means no geo information (anonymiser / Tor exit).
ATTACKER_COUNTRIES: tuple[str | None, ...] = ("RU", "CN", "KP", "BR", "NG", None, "US", "NL")
_ATTACKER_COUNTRY_WEIGHTS: tuple[float, ...] = (0.24, 0.2, 0.05, 0.12, 0.12, 0.13, 0.08, 0.06)

ATTACKER_AGENTS: tuple[str, ...] = (
    "python-requests/2.31.0",
    "curl/8.5.0",
    "Go-http-client/1.1",
    "aws-cli/2.15.10 Python/3.11.6 Linux/5.15.0",
    "Boto3/1.34.14 md/Botocore#1.34.14 Python/3.12.1 Linux/6.5.0",
    "rclone/v1.65.0",
    "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
)


class IpAllocator:
    """Hands out unique, plausible public IPv4 addresses per country."""

    def __init__(self) -> None:
        self._used: set[str] = set()

    def __contains__(self, ip: object) -> bool:
        return ip in self._used

    def allocate(self, rng: random.Random, country: str | None) -> str:
        blocks = COUNTRY_BLOCKS.get(country or UNKNOWN_COUNTRY)
        if blocks is None:
            raise ValueError(f"no IP blocks for country {country!r}")
        for _ in range(10_000):
            first, (b_lo, b_hi), (c_lo, c_hi) = rng.choice(blocks)
            octets = (first, rng.randint(b_lo, b_hi), rng.randint(c_lo, c_hi), rng.randint(1, 254))
            ip = ".".join(map(str, octets))
            if ip in self._used or not ipaddress.IPv4Address(ip).is_global:
                continue
            self._used.add(ip)
            return ip
        raise RuntimeError(f"IP space for {country!r} exhausted")


# ------------------------------------------------------------------------------------ content
@dataclass(frozen=True, slots=True)
class ContentKind:
    """A type of stored content: file extension, payload entropy range and size distribution."""

    name: str
    ext: str
    entropy: tuple[float, float]  # bits per byte of the payload as uploaded
    size_mu: float  # log-normal parameters of the object size in bytes
    size_sigma: float


CONTENT_KINDS: dict[str, ContentKind] = {
    k.name: k
    for k in (
        ContentKind("text", "txt", (4.0, 5.2), math.log(12_000), 1.0),
        ContentKind("json", "json", (4.6, 5.8), math.log(6_000), 0.9),
        ContentKind("csv", "csv", (4.3, 5.4), math.log(80_000), 1.1),
        ContentKind("log", "log", (5.0, 6.0), math.log(200_000), 1.2),
        ContentKind("pdf", "pdf", (7.2, 7.85), math.log(300_000), 1.0),
        ContentKind("office", "xlsx", (7.55, 7.92), math.log(90_000), 1.0),
        # Compressed media and archives legitimately sit close to 8 bits/byte.
        ContentKind("image", "jpg", (7.6, 7.97), math.log(1_800_000), 0.8),
        ContentKind("archive", "tar.gz", (7.8, 7.99), math.log(50_000_000), 1.2),
        ContentKind("parquet", "parquet", (7.7, 7.98), math.log(8_000_000), 1.0),
    )
}

MAX_OBJECT_SIZE = 5 * 1024**3


def sample_size(rng: random.Random, kind: str) -> int:
    spec = CONTENT_KINDS[kind]
    return int(min(MAX_OBJECT_SIZE, max(64.0, rng.lognormvariate(spec.size_mu, spec.size_sigma))))


def sample_entropy(rng: random.Random, kind: str) -> float:
    lo, hi = CONTENT_KINDS[kind].entropy
    return round(rng.uniform(lo, hi), 4)


@dataclass(slots=True)
class StoredObject:
    bucket: str
    key: str
    size: int
    kind: str


# ----------------------------------------------------------------------------------- profiles
@dataclass(slots=True)
class UserProfile:
    """A principal (API key) of the simulated organisation."""

    principal: str  # API key id: 12 lowercase hex characters
    name: str  # human-readable label, e.g. "analyst-07"
    role: str  # reader / writer / mixed / media / backup / etl / sync / app
    country: str  # home country (ISO-3166 alpha-2)
    ips: list[str]  # known source IPs, most used first
    user_agent: str
    buckets: list[str]  # buckets this principal normally works in
    work_start: float = 6.0  # UTC hour the working day starts
    work_hours: float = 9.0
    night_shift: bool = False
    is_service: bool = False
    countries: set[str] = field(default_factory=set)  # every country it legitimately used


def new_key_id(rng: random.Random) -> str:
    return f"{rng.getrandbits(48):012x}"


def new_event_id(rng: random.Random) -> str:
    return f"{rng.getrandbits(128):032x}"


def make_event(
    rng: random.Random,
    ts: datetime,
    *,
    principal: str,
    ip: str,
    action: Action,
    label: AttackType,
    country: str | None,
    bucket: str = "",
    key: str | None = None,
    nbytes: int = 0,
    success: bool = True,
    entropy: float | None = None,
    user_agent: str = "",
) -> AccessEvent:
    """Build a labelled event with a deterministic id drawn from ``rng``."""
    return AccessEvent(
        event_id=new_event_id(rng),
        timestamp=ts,
        principal=principal,
        source_ip=ip,
        user_agent=user_agent,
        action=action,
        bucket=bucket,
        object_key=key,
        bytes_transferred=max(0, int(nbytes)),
        success=success,
        country=country,
        payload_entropy=entropy,
        label=label,
    )


@dataclass(slots=True)
class ScenarioContext:
    """Everything an attack scenario may know about the simulated organisation."""

    window_start: datetime
    window_end: datetime
    users: list[UserProfile]
    objects: dict[str, list[StoredObject]]  # bucket -> stored objects
    ips: IpAllocator
    # principal -> sorted POSIX timestamps of its benign events (used to pick active victims)
    activity: dict[str, list[float]] = field(default_factory=dict)

    def history(self, principal: str, at: datetime) -> int:
        """How many benign events ``principal`` produced before ``at``."""
        return bisect_left(self.activity.get(principal, []), at.timestamp())

    def candidates(
        self,
        at: datetime,
        *,
        roles: Sequence[str] | None = None,
        humans_only: bool = True,
        min_history: int = MIN_HISTORY,
    ) -> list[UserProfile]:
        out = []
        for u in self.users:
            if humans_only and u.is_service:
                continue
            if roles is not None and u.role not in roles:
                continue
            if self.history(u.principal, at) >= min_history:
                out.append(u)
        return out

    def pick_victim(
        self, rng: random.Random, at: datetime, *, roles: Sequence[str] | None = None
    ) -> UserProfile:
        """An established human principal whose credentials the attacker holds."""
        pool = self.candidates(at, roles=roles) or self.candidates(at)
        if not pool:
            humans = [u for u in self.users if not u.is_service] or self.users
            if not humans:
                raise ValueError("the simulated organisation has no principals")
            best = max(self.history(u.principal, at) for u in humans)
            pool = [u for u in humans if self.history(u.principal, at) == best]
        return rng.choice(pool)

    def objects_of(self, user: UserProfile) -> list[StoredObject]:
        pool = [o for b in user.buckets for o in self.objects.get(b, [])]
        return pool or [o for objs in self.objects.values() for o in objs]

    def all_objects(self) -> list[StoredObject]:
        return [o for objs in self.objects.values() for o in objs]


ScenarioGenerator = Callable[[random.Random, datetime, ScenarioContext], list[AccessEvent]]


# ------------------------------------------------------------------------------------ helpers
def _clock(rng: random.Random, start: datetime, mean_gap: float, min_gap: float = 0.01
           ) -> Iterator[datetime]:
    """Yield ``start`` and then successive timestamps with exponential gaps."""
    t = 0.0
    while True:
        yield start + timedelta(seconds=t)
        t += min_gap + rng.expovariate(1.0 / max(mean_gap, 1e-3))


def _attacker_origin(
    rng: random.Random,
    ctx: ScenarioContext,
    exclude: set[str] | None = None,
    *,
    allow_unknown: bool = True,
) -> tuple[str, str | None]:
    """A fresh attacker IP and its country, avoiding the victim's known countries."""
    exclude = exclude or set()
    choices = [
        (c, w)
        for c, w in zip(ATTACKER_COUNTRIES, _ATTACKER_COUNTRY_WEIGHTS, strict=True)
        if (c is None and allow_unknown) or (c is not None and c not in exclude)
    ] or [("RU", 1.0)]
    countries, weights = zip(*choices, strict=True)
    country = rng.choices(countries, weights=weights)[0]
    return ctx.ips.allocate(rng, country), country


def _victim_countries(user: UserProfile) -> set[str]:
    return {user.country} | user.countries


def _sample_objects(
    rng: random.Random, pool: Sequence[StoredObject], n: int
) -> list[StoredObject]:
    """``n`` objects, distinct as long as the pool allows it."""
    if not pool:
        return []
    if n <= len(pool):
        return rng.sample(list(pool), n)
    return list(pool) + [rng.choice(pool) for _ in range(n - len(pool))]


SENSITIVE_GUESSES: tuple[str, ...] = (
    ".env", ".git/config", "config/secrets.yaml", "config/credentials.json", "id_rsa",
    ".aws/credentials", "db/dump.sql", "backup/latest.tar.gz", "backup.zip", "wp-config.php",
    "terraform.tfstate", "keys/private.pem", "admin/passwords.txt", "export/users.csv",
    "prod/database.sql.gz", ".htpasswd", "jenkins/credentials.xml", "k8s/kubeconfig",
)
GUESSED_BUCKETS: tuple[str, ...] = (
    "backup", "backups", "prod", "prod-db", "secrets", "internal", "dev", "staging", "logs",
    "private", "data", "admin", "terraform-state", "db-dumps",
)
LIST_PREFIXES: tuple[str, ...] = (
    "", "a", "b", "c", "admin/", "backup/", "config/", "db/", "export/", "exports/", "keys/",
    "private/", "prod/", "reports/", "secrets/", "tmp/", "users/", "invoices/", "payroll/",
    "employees/", "crm/", "src/", ".git/", "builds/", "images/", "warehouse/", "sessions/",
)


# ------------------------------------------------------------------------------- the attacks
def brute_force(rng: random.Random, start: datetime, ctx: ScenarioContext) -> list[AccessEvent]:
    """Password-spraying / key guessing: many failed authentications from one source."""
    label = AttackType.BRUTE_FORCE
    ip, country = _attacker_origin(rng, ctx)
    agent = rng.choice(ATTACKER_AGENTS)
    variant = rng.choices(("dictionary", "stuffing", "low_and_slow"), weights=(0.45, 0.35, 0.2))[0]
    buckets = list(ctx.objects) or [""]
    if variant == "dictionary":
        attempts, mean_gap = rng.randint(60, 400), rng.uniform(0.05, 0.6)
    elif variant == "stuffing":
        attempts, mean_gap = rng.randint(50, 300), rng.uniform(0.2, 1.5)
    else:
        attempts, mean_gap = rng.randint(25, 90), rng.uniform(20.0, 75.0)

    known = [u.principal for u in ctx.users]
    guessed = [new_key_id(rng) for _ in range(rng.randint(20, 120))]
    fixed_target = rng.choice(known) if known and rng.random() < 0.3 else "anonymous"
    events: list[AccessEvent] = []
    clock = _clock(rng, start, mean_gap)
    for _ in range(attempts):
        if variant == "stuffing":
            # Leaked key ids mixed with guesses: many principals from a single IP.
            principal = rng.choice(known) if known and rng.random() < 0.4 else rng.choice(guessed)
        elif rng.random() < 0.85:
            principal = fixed_target
        else:
            principal = "anonymous"
        events.append(make_event(
            rng, next(clock), principal=principal, ip=ip, action=Action.AUTH, label=label,
            country=country, bucket=rng.choice(buckets) if rng.random() < 0.7 else "",
            success=False, user_agent=agent,
        ))

    if rng.random() < 0.35 and ctx.users:
        # One guess finally works: the attacker immediately looks around.
        victim = ctx.pick_victim(rng, start)
        pool = ctx.objects_of(victim)
        bucket = rng.choice(victim.buckets) if victim.buckets else ""
        events.append(make_event(
            rng, next(clock), principal=victim.principal, ip=ip, action=Action.LIST,
            label=label, country=country, bucket=bucket, user_agent=agent,
        ))
        for obj in _sample_objects(rng, pool, rng.randint(1, 5)):
            events.append(make_event(
                rng, next(clock), principal=victim.principal, ip=ip, action=Action.READ,
                label=label, country=country, bucket=obj.bucket, key=obj.key, nbytes=obj.size,
                user_agent=agent,
            ))
    return events


def data_exfiltration(
    rng: random.Random, start: datetime, ctx: ScenarioContext
) -> list[AccessEvent]:
    """A stolen key used from a new location to download many distinct objects."""
    label = AttackType.DATA_EXFILTRATION
    victim = ctx.pick_victim(rng, start)
    if rng.random() < 0.15:
        # Residential proxy in the victim's own country: only the IP is new.
        country: str | None = victim.country
        ip = ctx.ips.allocate(rng, country)
    else:
        ip, country = _attacker_origin(rng, ctx, exclude=_victim_countries(victim))
    agent = rng.choice(ATTACKER_AGENTS)
    variant = rng.choices(("smash_and_grab", "slow_drip", "targeted"), weights=(0.5, 0.3, 0.2))[0]
    # "Prime then wait": one harmless request from the attacker's location an hour or more
    # before the download, hoping the location is familiar by the time it matters.
    primed = rng.random() < 0.3

    # Half of the keys are unrestricted, so every bucket is reachable.
    pool = ctx.all_objects() if rng.random() < 0.5 else ctx.objects_of(victim)
    if variant == "smash_and_grab":
        n, mean_gap = rng.randint(120, 500), rng.uniform(0.1, 0.8)
        targets = _sample_objects(rng, pool, n)
    elif variant == "slow_drip":
        n, mean_gap = rng.randint(40, 160), rng.uniform(15.0, 45.0)
        targets = _sample_objects(rng, pool, n)
    else:
        n, mean_gap = rng.randint(25, 80), rng.uniform(1.0, 6.0)
        targets = sorted(pool, key=lambda o: o.size, reverse=True)[: n * 3]
        targets = _sample_objects(rng, targets, n)

    clock = _clock(rng, start, mean_gap)
    events: list[AccessEvent] = []
    buckets = sorted({o.bucket for o in targets})
    if primed and buckets:
        lead = timedelta(minutes=rng.uniform(61.0, 180.0))
        prime_at = max(ctx.window_start + timedelta(minutes=1), start - lead)
        events.append(make_event(
            rng, prime_at, principal=victim.principal, ip=ip, action=Action.LIST, label=label,
            country=country, bucket=rng.choice(buckets), user_agent=agent,
        ))
    for bucket in rng.sample(buckets, k=min(4, len(buckets))):
        events.append(make_event(
            rng, next(clock), principal=victim.principal, ip=ip, action=Action.LIST, label=label,
            country=country, bucket=bucket, user_agent=agent,
        ))
    for obj in targets:
        events.append(make_event(
            rng, next(clock), principal=victim.principal, ip=ip, action=Action.READ, label=label,
            country=country, bucket=obj.bucket, key=obj.key, nbytes=obj.size, user_agent=agent,
        ))
    return events


def enumeration(rng: random.Random, start: datetime, ctx: ScenarioContext) -> list[AccessEvent]:
    """Mapping the namespace: rapid listings with many prefixes and probes for secrets."""
    label = AttackType.ENUMERATION
    victim = ctx.pick_victim(rng, start)
    ip, country = _attacker_origin(rng, ctx, exclude=_victim_countries(victim))
    agent = rng.choice(ATTACKER_AGENTS)
    if rng.random() < 0.65:
        n, mean_gap = rng.randint(120, 400), rng.uniform(0.05, 0.4)
    else:
        n, mean_gap = rng.randint(50, 150), rng.uniform(4.0, 20.0)
    real_buckets = list(ctx.objects)
    all_objects = ctx.all_objects()
    clock = _clock(rng, start, mean_gap)
    events: list[AccessEvent] = []
    for _ in range(n):
        ts = next(clock)
        roll = rng.random()
        if roll < 0.55:
            # Listing: real buckets succeed, guessed bucket names fail (not found / denied).
            if real_buckets and rng.random() < 0.7:
                bucket, ok = rng.choice(real_buckets), True
            else:
                bucket, ok = rng.choice(GUESSED_BUCKETS), False
            events.append(make_event(
                rng, ts, principal=victim.principal, ip=ip, action=Action.LIST, label=label,
                country=country, bucket=bucket, success=ok, user_agent=agent,
            ))
        elif roll < 0.85 or not all_objects:
            # Probing for well-known secret files: almost always 404.
            bucket = rng.choice(real_buckets) if real_buckets else rng.choice(GUESSED_BUCKETS)
            key = rng.choice(SENSITIVE_GUESSES)
            if rng.random() < 0.4:
                key = f"{rng.choice(LIST_PREFIXES[1:])}{key}"
            events.append(make_event(
                rng, ts, principal=victim.principal, ip=ip, action=Action.READ, label=label,
                country=country, bucket=bucket, key=key, success=False, user_agent=agent,
            ))
        else:
            # HEAD-like probe of a real object: metadata only, (almost) no bytes.
            obj = rng.choice(all_objects)
            events.append(make_event(
                rng, ts, principal=victim.principal, ip=ip, action=Action.READ, label=label,
                country=country, bucket=obj.bucket, key=obj.key, nbytes=rng.randint(0, 512),
                user_agent=agent,
            ))
    return events


def ransomware(rng: random.Random, start: datetime, ctx: ScenarioContext) -> list[AccessEvent]:
    """Read every object, overwrite it in place with ciphertext, optionally wipe backups."""
    label = AttackType.RANSOMWARE
    victim = ctx.pick_victim(rng, start, roles=("writer", "mixed", "media", "reader"))
    if rng.random() < 0.5 and victim.ips:
        # Infected workstation: the encryption runs from the victim's usual address.
        ip, country = victim.ips[0], victim.country
        agent = victim.user_agent
    else:
        ip, country = _attacker_origin(rng, ctx, exclude=_victim_countries(victim))
        agent = rng.choice(ATTACKER_AGENTS)
    if rng.random() < 0.65:
        n, mean_gap = rng.randint(50, 220), rng.uniform(0.05, 0.5)
    else:
        n, mean_gap = rng.randint(25, 80), rng.uniform(4.0, 25.0)
    pool = ctx.objects_of(victim)
    targets = _sample_objects(rng, pool, min(n, len(pool)))
    clock = _clock(rng, start, mean_gap)
    events: list[AccessEvent] = []
    for bucket in sorted({o.bucket for o in targets}):
        events.append(make_event(
            rng, next(clock), principal=victim.principal, ip=ip, action=Action.LIST, label=label,
            country=country, bucket=bucket, user_agent=agent,
        ))
    for obj in targets:
        events.append(make_event(
            rng, next(clock), principal=victim.principal, ip=ip, action=Action.READ, label=label,
            country=country, bucket=obj.bucket, key=obj.key, nbytes=obj.size, user_agent=agent,
        ))
        events.append(make_event(
            rng, next(clock), principal=victim.principal, ip=ip, action=Action.WRITE,
            label=label, country=country, bucket=obj.bucket, key=obj.key,
            nbytes=obj.size + rng.randint(16, 544), entropy=round(rng.uniform(7.9, 8.0), 4),
            user_agent=agent,
        ))
    encrypted = {(o.bucket, o.key) for o in targets}
    if rng.random() < 0.35:
        # Destroy the remaining copies so the victim cannot restore without paying.
        leftovers = [o for o in pool if (o.bucket, o.key) not in encrypted]
        for obj in _sample_objects(rng, leftovers, min(len(leftovers), rng.randint(10, 60))):
            events.append(make_event(
                rng, next(clock), principal=victim.principal, ip=ip, action=Action.DELETE,
                label=label, country=country, bucket=obj.bucket, key=obj.key, user_agent=agent,
            ))
    return events


def mass_deletion(rng: random.Random, start: datetime, ctx: ScenarioContext) -> list[AccessEvent]:
    """A compromised key or a malicious insider deletes many objects quickly."""
    label = AttackType.MASS_DELETION
    victim = ctx.pick_victim(rng, start)
    if rng.random() < 0.4 and victim.ips:
        ip, country, agent = victim.ips[0], victim.country, victim.user_agent  # insider
    else:
        ip, country = _attacker_origin(rng, ctx, exclude=_victim_countries(victim))
        agent = rng.choice(ATTACKER_AGENTS)
    variant = rng.choices(("burst", "paced", "diluted"), weights=(0.55, 0.25, 0.2))[0]
    if variant == "burst":
        n, mean_gap = rng.randint(80, 400), rng.uniform(0.05, 0.5)
    elif variant == "paced":
        n, mean_gap = rng.randint(40, 120), rng.uniform(5.0, 25.0)
    else:
        # Deletes interleaved with cheap reads keep the delete *ratio* low.
        n, mean_gap = rng.randint(60, 200), rng.uniform(2.0, 5.0)
    reads_per_delete = rng.randint(2, 4) if variant == "diluted" else 0
    pool = ctx.objects_of(victim)
    targets = _sample_objects(rng, pool, min(n, len(pool)))
    clock = _clock(rng, start, mean_gap)
    events: list[AccessEvent] = []
    buckets = sorted({o.bucket for o in targets})
    for bucket in buckets:
        events.append(make_event(
            rng, next(clock), principal=victim.principal, ip=ip, action=Action.LIST, label=label,
            country=country, bucket=bucket, user_agent=agent,
        ))
    for i, obj in enumerate(targets):
        if i and i % 50 == 0 and buckets:  # page through the listing as it goes
            events.append(make_event(
                rng, next(clock), principal=victim.principal, ip=ip, action=Action.LIST,
                label=label, country=country, bucket=obj.bucket, user_agent=agent,
            ))
        for decoy in _sample_objects(rng, pool, reads_per_delete):
            events.append(make_event(
                rng, next(clock), principal=victim.principal, ip=ip, action=Action.READ,
                label=label, country=country, bucket=decoy.bucket, key=decoy.key,
                nbytes=decoy.size, user_agent=agent,
            ))
        events.append(make_event(
            rng, next(clock), principal=victim.principal, ip=ip, action=Action.DELETE,
            label=label, country=country, bucket=obj.bucket, key=obj.key, user_agent=agent,
        ))
    return events


def credential_misuse(
    rng: random.Random, start: datetime, ctx: ScenarioContext
) -> list[AccessEvent]:
    """A valid key used from a new country, typically at night, with modest activity.

    This is the subtle case: volume and operation mix resemble the victim's normal
    behaviour; only *where* and *when* give it away.
    """
    label = AttackType.CREDENTIAL_MISUSE
    victim = ctx.pick_victim(rng, start)
    exclude = _victim_countries(victim)
    if rng.random() < 0.7:
        # This scenario is about a *known* but new country, so no anonymisers.
        ip, country = _attacker_origin(rng, ctx, exclude=exclude, allow_unknown=False)
    else:
        options = [c for c in ("US", "GB", "NL", "DE", "FR", "BR") if c not in exclude] or ["BR"]
        country = rng.choice(options)
        ip = ctx.ips.allocate(rng, country)
    agent = victim.user_agent if rng.random() < 0.6 else rng.choice(ATTACKER_AGENTS)
    n = rng.randint(8, 60)
    pool = ctx.objects_of(victim)
    clock = _clock(rng, start, rng.uniform(8.0, 60.0), min_gap=0.5)
    events: list[AccessEvent] = []
    for _ in range(n):
        ts = next(clock)
        action = rng.choices((Action.READ, Action.LIST, Action.WRITE), weights=(0.6, 0.3, 0.1))[0]
        if action is Action.LIST or not pool:
            events.append(make_event(
                rng, ts, principal=victim.principal, ip=ip, action=Action.LIST, label=label,
                country=country, bucket=rng.choice(victim.buckets) if victim.buckets else "",
                user_agent=agent,
            ))
            continue
        obj = rng.choice(pool)
        if action is Action.READ:
            events.append(make_event(
                rng, ts, principal=victim.principal, ip=ip, action=Action.READ, label=label,
                country=country, bucket=obj.bucket, key=obj.key, nbytes=obj.size,
                user_agent=agent,
            ))
        else:
            kind = rng.choice(("text", "csv", "json"))
            events.append(make_event(
                rng, ts, principal=victim.principal, ip=ip, action=Action.WRITE, label=label,
                country=country, bucket=obj.bucket,
                key=f"{obj.key.rsplit('/', 1)[0]}/notes-{rng.getrandbits(24):06x}.txt",
                nbytes=sample_size(rng, kind), entropy=sample_entropy(rng, kind),
                user_agent=agent,
            ))
    return events


ATTACK_SCENARIOS: dict[AttackType, ScenarioGenerator] = {
    AttackType.BRUTE_FORCE: brute_force,
    AttackType.DATA_EXFILTRATION: data_exfiltration,
    AttackType.ENUMERATION: enumeration,
    AttackType.RANSOMWARE: ransomware,
    AttackType.MASS_DELETION: mass_deletion,
    AttackType.CREDENTIAL_MISUSE: credential_misuse,
}


def utc(dt: datetime) -> datetime:
    """Normalise a datetime to timezone-aware UTC (naive values are taken as UTC)."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)
