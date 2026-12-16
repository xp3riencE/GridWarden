"""Pluggable object-storage backends.

Backends only ever receive ciphertext: the gateway encrypts objects before
calling :meth:`StorageBackend.put_object`.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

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
from jyuneslymer.storage.local import LocalStorage
from jyuneslymer.storage.s3 import S3Storage

if TYPE_CHECKING:  # pragma: no cover
    from jyuneslymer.config import Settings

__all__ = [
    "BucketNotFound",
    "InvalidName",
    "LocalStorage",
    "ObjectInfo",
    "ObjectNotFound",
    "S3Storage",
    "StorageBackend",
    "StorageError",
    "create_storage",
    "validate_bucket",
    "validate_key",
]


def create_storage(settings: Settings) -> StorageBackend:
    """Build the storage backend selected by ``settings.storage_backend``."""
    backend = settings.storage_backend
    if backend == "local":
        return LocalStorage(settings.resolved_local_storage_root)
    if backend == "s3":
        access = settings.s3_access_key.get_secret_value() if settings.s3_access_key else None
        secret = settings.s3_secret_key.get_secret_value() if settings.s3_secret_key else None
        return S3Storage(
            endpoint_url=settings.s3_endpoint_url,
            region=settings.s3_region,
            access_key=access,
            secret_key=secret,
            bucket_prefix=settings.s3_bucket_prefix,
        )
    raise ValueError(f"unknown storage backend: {backend!r}")
