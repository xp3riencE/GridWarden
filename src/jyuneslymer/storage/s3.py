"""S3-compatible storage backend (AWS S3, MinIO, Ceph RGW, Wasabi, R2, ...).

``boto3`` is an optional dependency (``pip install jyuneslymer[s3]``) and is only
imported when an :class:`S3Storage` is constructed. Object metadata is stored as
S3 user metadata (``x-amz-meta-*``); S3 lower-cases metadata keys, so keys are
lower-cased on write for consistent round trips. ``bucket_prefix`` is prepended
to every bucket name, which lets several deployments share one account.
"""

from __future__ import annotations

import logging
import re
from typing import TYPE_CHECKING, Any

from jyuneslymer.models import utcnow
from jyuneslymer.storage.base import (
    BucketNotFound,
    InvalidName,
    ObjectInfo,
    ObjectNotFound,
    StorageBackend,
    StorageError,
    validate_bucket,
    validate_key,
)

if TYPE_CHECKING:  # pragma: no cover
    from botocore.client import BaseClient

logger = logging.getLogger(__name__)

_PREFIX_RE = re.compile(r"^[a-z0-9][a-z0-9.-]*$")
_META_KEY_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
_MAX_BUCKET_LEN = 63
_LIST_PAGE = 1000

_NOT_FOUND_CODES = {"404", "NoSuchKey", "NotFound"}
_NO_BUCKET_CODES = {"NoSuchBucket"}
_BUCKET_EXISTS_CODES = {"BucketAlreadyOwnedByYou"}


def _import_boto3() -> Any:
    try:
        import boto3
    except ImportError as exc:  # pragma: no cover - exercised only without boto3
        raise StorageError(
            "the S3 backend requires boto3; install it with `pip install jyuneslymer[s3]`"
        ) from exc
    return boto3


def _error_code(exc: Exception) -> str:
    response = getattr(exc, "response", None) or {}
    code = (response.get("Error") or {}).get("Code")
    if code:
        return str(code)
    status = (response.get("ResponseMetadata") or {}).get("HTTPStatusCode")
    return str(status) if status else ""


def _validate_metadata(metadata: dict[str, str] | None) -> dict[str, str]:
    if not metadata:
        return {}
    clean: dict[str, str] = {}
    for k, v in metadata.items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise InvalidName("metadata keys and values must be strings")
        lk = k.lower()
        if not _META_KEY_RE.fullmatch(lk):
            raise InvalidName(f"invalid metadata key: {k!r}")
        if not v.isascii() or any(ord(c) < 0x20 for c in v):
            raise InvalidName(f"metadata value for {k!r} must be printable ASCII")
        clean[lk] = v
    return clean


class S3Storage(StorageBackend):
    """Stores objects in an S3-compatible service through boto3."""

    name = "s3"

    def __init__(
        self,
        endpoint_url: str | None,
        region: str,
        access_key: str | None,
        secret_key: str | None,
        bucket_prefix: str = "",
        *,
        client: BaseClient | None = None,
    ) -> None:
        if bucket_prefix and not _PREFIX_RE.fullmatch(bucket_prefix):
            raise InvalidName(f"invalid bucket prefix: {bucket_prefix!r}")
        self._prefix = bucket_prefix
        self._region = region
        self._endpoint_url = endpoint_url
        if client is None:
            boto3 = _import_boto3()
            from botocore.config import Config

            client = boto3.client(
                "s3",
                endpoint_url=endpoint_url or None,
                region_name=region,
                aws_access_key_id=access_key or None,
                aws_secret_access_key=secret_key or None,
                config=Config(
                    signature_version="s3v4",
                    retries={"max_attempts": 3, "mode": "standard"},
                    connect_timeout=5,
                    read_timeout=30,
                ),
            )
        from botocore.exceptions import BotoCoreError, ClientError

        self._client_error: type[Exception] = ClientError
        self._botocore_error: type[Exception] = BotoCoreError
        self._client = client

    def __repr__(self) -> str:  # never expose credentials
        return f"S3Storage(endpoint_url={self._endpoint_url!r}, region={self._region!r})"

    # ------------------------------------------------------------- helpers
    def _bucket(self, bucket: str) -> str:
        validate_bucket(bucket)
        full = f"{self._prefix}{bucket}"
        if len(full) > _MAX_BUCKET_LEN:
            raise InvalidName(f"bucket name too long with prefix: {full!r}")
        return full

    def validate_bucket_name(self, bucket: str) -> None:
        self._bucket(bucket)

    @property
    def max_bucket_name_length(self) -> int:
        return _MAX_BUCKET_LEN - len(self._prefix)

    def _translate(self, exc: Exception, bucket: str, key: str | None = None) -> StorageError:
        """Map a boto exception onto our error hierarchy (no secrets in messages)."""
        if isinstance(exc, self._client_error):
            code = _error_code(exc)
            if code in _NO_BUCKET_CODES:
                return BucketNotFound(bucket)
            if code in _NOT_FOUND_CODES:
                return (
                    ObjectNotFound(f"{bucket}/{key}") if key is not None else BucketNotFound(bucket)
                )
            return StorageError(f"S3 request failed ({code or 'unknown error'})")
        return StorageError(f"S3 request failed ({type(exc).__name__})")

    def _errors(self) -> tuple[type[Exception], ...]:
        return (self._client_error, self._botocore_error)

    def bucket_exists(self, bucket: str) -> bool:
        full = self._bucket(bucket)
        try:
            self._client.head_bucket(Bucket=full)
        except self._errors() as exc:
            err = self._translate(exc, bucket)
            if isinstance(err, BucketNotFound):
                return False
            raise err from exc
        return True

    # ----------------------------------------------------------- interface
    def ensure_bucket(self, bucket: str) -> None:
        if self.bucket_exists(bucket):
            return
        full = self._bucket(bucket)
        params: dict[str, Any] = {"Bucket": full}
        if self._region and self._region != "us-east-1":
            params["CreateBucketConfiguration"] = {"LocationConstraint": self._region}
        try:
            self._client.create_bucket(**params)
        except self._errors() as exc:
            if _error_code(exc) in _BUCKET_EXISTS_CODES:
                return
            raise self._translate(exc, bucket) from exc
        logger.info("created bucket %s", full)

    def put_object(
        self, bucket: str, key: str, data: bytes, metadata: dict[str, str] | None = None
    ) -> ObjectInfo:
        full = self._bucket(bucket)
        validate_key(key)
        meta = _validate_metadata(metadata)
        data = bytes(data)
        try:
            self._client.put_object(Bucket=full, Key=key, Body=data, Metadata=meta)
        except self._errors() as exc:
            raise self._translate(exc, bucket, key) from exc
        return ObjectInfo(
            bucket=bucket, key=key, size=len(data), last_modified=utcnow(), metadata=meta
        )

    def get_object(self, bucket: str, key: str) -> tuple[bytes, ObjectInfo]:
        full = self._bucket(bucket)
        validate_key(key)
        try:
            resp = self._client.get_object(Bucket=full, Key=key)
            body = resp["Body"]
            try:
                data = body.read()
            finally:
                body.close()
        except self._errors() as exc:
            raise self._translate(exc, bucket, key) from exc
        info = ObjectInfo(
            bucket=bucket,
            key=key,
            size=int(resp.get("ContentLength", len(data))),
            last_modified=resp.get("LastModified"),
            metadata=dict(resp.get("Metadata") or {}),
        )
        return data, info

    def head_object(self, bucket: str, key: str) -> ObjectInfo:
        full = self._bucket(bucket)
        validate_key(key)
        try:
            resp = self._client.head_object(Bucket=full, Key=key)
        except self._errors() as exc:
            err = self._translate(exc, bucket, key)
            # HEAD responses carry no body, so S3 cannot say *what* was missing.
            if isinstance(err, ObjectNotFound) and not self.bucket_exists(bucket):
                raise BucketNotFound(bucket) from exc
            raise err from exc
        return ObjectInfo(
            bucket=bucket,
            key=key,
            size=int(resp.get("ContentLength", 0)),
            last_modified=resp.get("LastModified"),
            metadata=dict(resp.get("Metadata") or {}),
        )

    def delete_object(self, bucket: str, key: str) -> None:
        # S3 deletes are idempotent; the interface requires ObjectNotFound when missing.
        self.head_object(bucket, key)
        full = self._bucket(bucket)
        try:
            self._client.delete_object(Bucket=full, Key=key)
        except self._errors() as exc:
            raise self._translate(exc, bucket, key) from exc

    def list_objects(
        self, bucket: str, prefix: str = "", limit: int = 1000, start_after: str = ""
    ) -> list[ObjectInfo]:
        if limit < 0:
            raise ValueError("limit must be >= 0")
        if not isinstance(prefix, str) or "\x00" in prefix:
            raise InvalidName("invalid prefix")
        if not isinstance(start_after, str) or "\x00" in start_after:
            raise InvalidName("invalid start_after")
        full = self._bucket(bucket)
        result: list[ObjectInfo] = []
        if limit == 0:
            return result
        token: str | None = None
        try:
            while True:
                remaining = limit - len(result)
                params: dict[str, Any] = {
                    "Bucket": full,
                    "Prefix": prefix,
                    "MaxKeys": max(1, min(_LIST_PAGE, remaining)),
                }
                if token:
                    params["ContinuationToken"] = token
                elif start_after:
                    params["StartAfter"] = start_after
                resp = self._client.list_objects_v2(**params)
                for item in resp.get("Contents") or []:
                    if len(result) >= limit:
                        break
                    result.append(
                        ObjectInfo(
                            bucket=bucket,
                            key=item["Key"],
                            size=int(item.get("Size", 0)),
                            last_modified=item.get("LastModified"),
                        )
                    )
                token = resp.get("NextContinuationToken")
                if len(result) >= limit or not resp.get("IsTruncated") or not token:
                    break
        except self._errors() as exc:
            raise self._translate(exc, bucket) from exc
        result.sort(key=lambda o: o.key)
        return result

    def healthy(self) -> bool:
        try:
            self._client.list_buckets()
        except self._errors() as exc:
            logger.warning("S3 health check failed: %s", _error_code(exc) or type(exc).__name__)
            return False
        return True
