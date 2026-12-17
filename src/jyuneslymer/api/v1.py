"""Client-facing object API (``/v1``), protected by the gateway pipeline."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from typing import Annotated

from fastapi import APIRouter, Query, Request
from fastapi.responses import Response
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from ..models import Action
from . import errors as E
from .deps import get_services
from .errors import GatewayError
from .gateway import AuthContext, Gateway, listing_size
from .schemas import BucketCreated, ObjectList, ObjectListing, ObjectStored
from .security import resolve_client

__all__ = ["router"]

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/v1", tags=["objects"])

MAX_LIST_LIMIT = 1000


def _authorize(
    request: Request, action: Action, bucket: str, key: str | None
) -> tuple[Gateway, AuthContext]:
    services = get_services(request)
    peer = request.client.host if request.client else None
    client = resolve_client(request.headers, peer, services.settings)
    gateway = Gateway(services)
    return gateway, gateway.authorize(client, request.headers, action, bucket, key)


def _content_length(request: Request) -> int | None:
    raw = request.headers.get("content-length")
    if raw is None:
        return None
    raw = raw.strip()
    if not raw.isdigit() or len(raw) > 18:
        raise GatewayError(400, "invalid content-length")
    return int(raw)


@router.put("/buckets/{bucket}", status_code=201, response_model=BucketCreated)
def create_bucket(bucket: str, request: Request) -> BucketCreated:
    gateway, ctx = _authorize(request, Action.WRITE, bucket, None)
    gateway.create_bucket(ctx)
    return BucketCreated(bucket=ctx.bucket)


@router.put("/buckets/{bucket}/objects/{key:path}", status_code=201, response_model=ObjectStored)
async def put_object(bucket: str, key: str, request: Request) -> ObjectStored:
    # Authentication and every body-independent check run *before* the body is read, so
    # unauthenticated or blocked clients cannot make the gateway buffer large uploads.
    declared = _content_length(request)
    gateway, ctx = await run_in_threadpool(_authorize, request, Action.WRITE, bucket, key)
    await run_in_threadpool(gateway.precheck_write, ctx, declared)
    settings = gateway.s.settings
    limit = settings.max_object_size
    budget = gateway.s.upload_budget
    assert budget is not None
    timeout = settings.upload_timeout_seconds or None
    body = bytearray()
    reserved = 0
    try:
        try:
            async with asyncio.timeout(timeout):
                async for chunk in request.stream():
                    if len(body) + len(chunk) > limit:
                        await run_in_threadpool(gateway.reject_too_large, ctx)
                        raise GatewayError(413, E.TOO_LARGE)  # pragma: no cover
                    # Every buffered byte counts against the process-wide budget, so a
                    # handful of concurrent large uploads cannot exhaust memory.
                    if not budget.reserve(len(chunk)):
                        logger.warning(
                            "upload buffer budget exhausted (%d bytes in flight): refusing "
                            "PUT by principal=%s", budget.used, ctx.principal,
                        )
                        raise GatewayError(
                            503, "server busy, retry later", headers={"Retry-After": "5"}
                        )
                    reserved += len(chunk)
                    body += chunk
        except TimeoutError:
            logger.info("upload body timed out (principal=%s)", ctx.principal)
            raise GatewayError(408, "request body timeout") from None
        except ClientDisconnect:
            # A client that goes away mid-upload is not a server error.
            logger.info(
                "client disconnected during upload (principal=%s, %d bytes received)",
                ctx.principal, len(body),
            )
            raise GatewayError(400, "incomplete request body") from None
        size = await run_in_threadpool(gateway.write_object, ctx, body)
    finally:
        with contextlib.suppress(Exception):
            body.clear()
        budget.release(reserved)
    return ObjectStored(bucket=ctx.bucket, key=key, size=size)


@router.get("/buckets/{bucket}/objects/{key:path}", response_class=Response)
def get_object(bucket: str, key: str, request: Request) -> Response:
    gateway, ctx = _authorize(request, Action.READ, bucket, key)
    data = gateway.read_object(ctx)
    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={"Content-Disposition": "attachment"},
    )


@router.delete("/buckets/{bucket}/objects/{key:path}", status_code=204, response_class=Response)
def delete_object(bucket: str, key: str, request: Request) -> Response:
    gateway, ctx = _authorize(request, Action.DELETE, bucket, key)
    gateway.delete_object(ctx)
    return Response(status_code=204)


@router.get("/buckets/{bucket}/objects", response_model=ObjectList)
def list_objects(
    bucket: str,
    request: Request,
    prefix: Annotated[str, Query(max_length=1024)] = "",
    limit: Annotated[int, Query(ge=1, le=MAX_LIST_LIMIT)] = MAX_LIST_LIMIT,
    start_after: Annotated[str, Query(max_length=1024)] = "",
) -> ObjectList:
    gateway, ctx = _authorize(request, Action.LIST, bucket, None)
    # One extra entry tells whether the listing is complete.
    infos = gateway.list_objects(ctx, prefix, limit + 1, start_after)
    truncated = len(infos) > limit
    infos = infos[:limit]
    return ObjectList(
        objects=[
            ObjectListing(key=i.key, size=listing_size(i), last_modified=i.last_modified)
            for i in infos
        ],
        is_truncated=truncated,
        next_start_after=infos[-1].key if truncated and infos else None,
    )
