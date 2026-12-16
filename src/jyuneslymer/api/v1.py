"""Client-facing object API (``/v1``), protected by the gateway pipeline."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Query, Request
from fastapi.responses import Response
from starlette.concurrency import run_in_threadpool

from ..models import Action
from . import errors as E
from .deps import get_services
from .errors import GatewayError
from .gateway import AuthContext, Gateway, listing_size
from .schemas import BucketCreated, ObjectList, ObjectListing, ObjectStored
from .security import resolve_client

__all__ = ["router"]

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
    limit = gateway.s.settings.max_object_size
    chunks: list[bytes] = []
    received = 0
    async for chunk in request.stream():
        received += len(chunk)
        if received > limit:
            await run_in_threadpool(gateway.reject_too_large, ctx)
            raise GatewayError(413, E.TOO_LARGE)  # pragma: no cover - reject always raises
        chunks.append(chunk)
    size = await run_in_threadpool(gateway.write_object, ctx, b"".join(chunks))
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
) -> ObjectList:
    gateway, ctx = _authorize(request, Action.LIST, bucket, None)
    infos = gateway.list_objects(ctx, prefix, limit)
    return ObjectList(
        objects=[
            ObjectListing(key=i.key, size=listing_size(i), last_modified=i.last_modified)
            for i in infos
        ]
    )
