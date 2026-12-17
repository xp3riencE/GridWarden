"""Pydantic request / response models of the HTTP API."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from ..models import Alert, ApiKey, Ban

__all__ = [
    "AckResponse",
    "AlertList",
    "BanList",
    "BucketCreated",
    "CreateKeyRequest",
    "CreateKeyResponse",
    "EventList",
    "HealthResponse",
    "KeyList",
    "LockdownList",
    "ObjectList",
    "ObjectListing",
    "ObjectStored",
    "StatusResponse",
]


class HealthResponse(BaseModel):
    status: str
    models_ready: bool
    storage: str


# --------------------------------------------------------------------------- client API
class BucketCreated(BaseModel):
    bucket: str


class ObjectStored(BaseModel):
    bucket: str
    key: str
    size: int


class ObjectListing(BaseModel):
    key: str
    size: int  # plaintext size (derived from the authenticated envelope length)
    last_modified: datetime | None = None


class ObjectList(BaseModel):
    objects: list[ObjectListing]
    # True when more objects match: request the next page with start_after=next_start_after.
    is_truncated: bool = False
    next_start_after: str | None = None


# --------------------------------------------------------------------------- admin API
class CreateKeyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=100)
    allowed_buckets: list[str] | None = Field(default=None, max_length=100)


class CreateKeyResponse(BaseModel):
    key_id: str
    api_key: str  # shown exactly once
    name: str
    allowed_buckets: list[str]
    created_at: datetime


class KeyList(BaseModel):
    keys: list[ApiKey]


class AlertList(BaseModel):
    alerts: list[Alert]


class BanList(BaseModel):
    bans: list[Ban]


class LockdownList(BaseModel):
    lockdowns: list[dict[str, Any]]


class EventList(BaseModel):
    events: list[dict[str, Any]]


class AckResponse(BaseModel):
    alert_id: str
    acknowledged: bool


class StatusResponse(BaseModel):
    id: str
    status: str
