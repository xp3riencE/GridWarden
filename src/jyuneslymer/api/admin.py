"""Administrative API (``/admin``) used by the dashboard and operators.

Every route requires the ``X-Admin-Token`` header (see :func:`deps.require_admin`).
"""

from __future__ import annotations

import logging
import re
from datetime import timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query

from ..models import Severity, utcnow
from .deps import require_admin
from .errors import GatewayError
from .schemas import (
    AckResponse,
    AlertList,
    BanList,
    CreateKeyRequest,
    CreateKeyResponse,
    EventList,
    KeyList,
    LockdownList,
    StatusResponse,
)
from .services import Services

__all__ = ["router"]

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/admin", tags=["admin"])

Admin = Annotated[Services, Depends(require_admin)]
Limit = Annotated[int, Query(ge=1, le=1000)]
_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_BUCKET_PARAM_RE = re.compile(r"^[a-z0-9.-]{1,63}$")


def _check_id(value: str) -> str:
    if not _ID_RE.fullmatch(value):
        raise GatewayError(404, "not found")
    return value


# ------------------------------------------------------------------------------ keys
@router.post("/keys", status_code=201, response_model=CreateKeyResponse)
def create_key(body: CreateKeyRequest, services: Admin) -> CreateKeyResponse:
    try:
        record, plaintext = services.db.create_api_key(body.name, body.allowed_buckets)
    except ValueError as exc:
        raise GatewayError(400, str(exc)) from None
    logger.info("admin created API key %s (%s)", record.key_id, record.name)
    return CreateKeyResponse(
        key_id=record.key_id,
        api_key=plaintext,
        name=record.name,
        allowed_buckets=record.allowed_buckets,
        created_at=record.created_at,
    )


@router.get("/keys", response_model=KeyList)
def list_keys(services: Admin) -> KeyList:
    return KeyList(keys=services.db.list_api_keys())


@router.delete("/keys/{key_id}", response_model=StatusResponse)
def revoke_key(key_id: str, services: Admin) -> StatusResponse:
    record = services.db.get_api_key(_check_id(key_id))
    if record is None:
        raise GatewayError(404, "not found")
    if not record.revoked:
        services.db.revoke_api_key(record.key_id, "revoked by administrator")
        logger.info("admin revoked API key %s", record.key_id)
    return StatusResponse(id=record.key_id, status="revoked")


# ------------------------------------------------------------------------------ alerts
@router.get("/alerts", response_model=AlertList)
def list_alerts(
    services: Admin,
    limit: Limit = 100,
    severity: Severity | None = None,
    unacknowledged_only: bool = False,
) -> AlertList:
    return AlertList(
        alerts=services.db.list_alerts(
            limit=limit, severity=severity, unacknowledged_only=unacknowledged_only
        )
    )


@router.post("/alerts/{alert_id}/ack", response_model=AckResponse)
def acknowledge_alert(alert_id: str, services: Admin) -> AckResponse:
    alert = services.db.get_alert(_check_id(alert_id))
    if alert is None:
        raise GatewayError(404, "not found")
    services.db.acknowledge_alert(alert.alert_id)  # idempotent for the caller
    return AckResponse(alert_id=alert.alert_id, acknowledged=True)


# ------------------------------------------------------------------------------ bans
@router.get("/bans", response_model=BanList)
def list_bans(services: Admin, active_only: bool = True) -> BanList:
    return BanList(bans=services.db.list_bans(active_only=active_only))


@router.delete("/bans/{ban_id}", response_model=StatusResponse)
def lift_ban(ban_id: str, services: Admin) -> StatusResponse:
    if not services.db.lift_ban(_check_id(ban_id)):
        raise GatewayError(404, "not found")
    logger.info("admin lifted ban %s", ban_id)
    return StatusResponse(id=ban_id, status="lifted")


# ------------------------------------------------------------------------------ lockdowns
@router.get("/lockdowns", response_model=LockdownList)
def list_lockdowns(services: Admin) -> LockdownList:
    return LockdownList(lockdowns=services.db.list_lockdowns())


@router.delete("/lockdowns/{bucket}", response_model=StatusResponse)
def unlock_bucket(bucket: str, services: Admin) -> StatusResponse:
    if not _BUCKET_PARAM_RE.fullmatch(bucket) or not services.db.unlock_bucket(bucket):
        raise GatewayError(404, "not found")
    logger.info("admin unlocked bucket %s", bucket)
    return StatusResponse(id=bucket, status="unlocked")


# ------------------------------------------------------------------------------ monitoring
@router.get("/stats")
def stats(
    services: Admin,
    hours: Annotated[int | None, Query(ge=1, le=24 * 90)] = None,
) -> dict[str, Any]:
    since = utcnow() - timedelta(hours=hours) if hours is not None else None
    return services.db.stats(since=since)


@router.get("/events", response_model=EventList)
def list_events(
    services: Admin,
    limit: Limit = 100,
    principal: Annotated[str | None, Query(max_length=64)] = None,
) -> EventList:
    return EventList(events=services.db.list_events(limit=limit, principal=principal))


@router.get("/model")
def model_info(services: Admin) -> dict[str, Any]:
    info = services.engine.model_info()
    info["training_in_progress"] = services.training_in_progress
    return info
