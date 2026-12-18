"""Core data models shared by every component.

These types are the contract between the gateway, the feature extractor, the
detection engine, the response engine, the simulator and persistence. Change
them carefully: trained models depend on the feature layout derived from them.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, Field


def utcnow() -> datetime:
    return datetime.now(UTC)


def new_id() -> str:
    return uuid.uuid4().hex


class Action(StrEnum):
    """What the principal tried to do against the protected storage."""

    READ = "read"  # download an object
    WRITE = "write"  # upload / overwrite an object
    DELETE = "delete"  # delete an object
    LIST = "list"  # list objects in a bucket
    AUTH = "auth"  # authentication attempt (only recorded for failures)


class AttackType(StrEnum):
    """Classes the supervised classifier predicts. NORMAL means benign."""

    NORMAL = "normal"
    BRUTE_FORCE = "brute_force"  # many failed authentications / credential stuffing
    DATA_EXFILTRATION = "data_exfiltration"  # bulk download of many / large objects
    ENUMERATION = "enumeration"  # aggressive listing / probing of the namespace
    RANSOMWARE = "ransomware"  # overwriting objects with high-entropy (encrypted) content
    MASS_DELETION = "mass_deletion"  # destructive bulk deletes
    CREDENTIAL_MISUSE = "credential_misuse"  # valid key used from a new IP/country, odd hours


class Verdict(StrEnum):
    ALLOW = "allow"
    ALERT = "alert"  # allowed, but an alert is raised for a human
    BLOCK = "block"  # request refused and response actions taken


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AccessEvent(BaseModel):
    """One access to the protected storage, as observed by the gateway."""

    event_id: str = Field(default_factory=new_id)
    timestamp: datetime = Field(default_factory=utcnow)
    principal: str  # API key id; "anonymous" when authentication failed without a known key
    source_ip: str
    user_agent: str = ""
    action: Action
    bucket: str = ""
    object_key: str | None = None
    bytes_transferred: int = 0  # bytes read (READ) or written (WRITE)
    success: bool = True
    country: str | None = None  # ISO-3166 alpha-2, when known
    payload_entropy: float | None = None  # Shannon entropy (bits/byte, 0..8) of WRITE payloads
    label: AttackType | None = None  # ground truth; set only by the simulator


class RuleHit(BaseModel):
    rule_id: str
    description: str
    severity: Severity
    attack_type: AttackType


class Detection(BaseModel):
    """Result of evaluating one event."""

    event_id: str
    risk_score: float  # 0..100
    verdict: Verdict
    attack_type: AttackType  # most likely class (NORMAL if benign)
    attack_confidence: float = 0.0  # classifier probability of attack_type, 0..1
    anomaly_score: float = 0.0  # 0..1, calibrated against benign traffic
    rule_hits: list[RuleHit] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)  # human-readable explanation
    features: dict[str, float] = Field(default_factory=dict)


class Alert(BaseModel):
    alert_id: str = Field(default_factory=new_id)
    created_at: datetime = Field(default_factory=utcnow)
    event_id: str
    principal: str
    source_ip: str
    bucket: str = ""
    attack_type: AttackType
    severity: Severity
    risk_score: float
    verdict: Verdict
    reasons: list[str] = Field(default_factory=list)
    actions_taken: list[str] = Field(default_factory=list)
    acknowledged: bool = False


class BanKind(StrEnum):
    PRINCIPAL = "principal"
    IP = "ip"


class Ban(BaseModel):
    ban_id: str = Field(default_factory=new_id)
    kind: BanKind
    value: str
    reason: str
    created_at: datetime = Field(default_factory=utcnow)
    expires_at: datetime | None = None  # None = permanent until lifted


class ApiKey(BaseModel):
    key_id: str
    name: str
    created_at: datetime = Field(default_factory=utcnow)
    revoked: bool = False
    revoked_reason: str | None = None
    # Buckets this key may access; empty list = all buckets.
    allowed_buckets: list[str] = Field(default_factory=list)


def severity_for_score(risk_score: float) -> Severity:
    if risk_score >= 90:
        return Severity.CRITICAL
    if risk_score >= 75:
        return Severity.HIGH
    if risk_score >= 50:
        return Severity.MEDIUM
    return Severity.LOW
