"""Storage backend interface.

The gateway never talks to a cloud SDK directly; it goes through a
``StorageBackend``. Objects handed to a backend are already encrypted by the
gateway, so a backend (and the cloud provider behind it) only ever sees
ciphertext. Adding Azure Blob / Google Cloud Storage means implementing this
class.
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from datetime import datetime

from pydantic import BaseModel


class StorageError(Exception):
    """Base class for storage failures."""


class ObjectNotFound(StorageError):
    pass


class BucketNotFound(StorageError):
    pass


class InvalidName(StorageError):
    pass


class ObjectInfo(BaseModel):
    bucket: str
    key: str
    size: int  # size of the stored (encrypted) blob in bytes
    last_modified: datetime | None = None
    metadata: dict[str, str] = {}


BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
MAX_KEY_LEN = 1024


def validate_bucket(bucket: str) -> None:
    if not BUCKET_RE.fullmatch(bucket) or ".." in bucket:
        raise InvalidName(f"invalid bucket name: {bucket!r}")


def validate_key(key: str) -> None:
    """Reject keys that could escape a bucket on path-based backends."""
    if not key or len(key) > MAX_KEY_LEN:
        raise InvalidName("object key must be 1..1024 characters")
    if key.startswith("/") or "\\" in key or "\x00" in key:
        raise InvalidName(f"invalid object key: {key!r}")
    parts = key.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise InvalidName(f"invalid object key: {key!r}")


class StorageBackend(ABC):
    """Minimal object-store interface (S3 semantics)."""

    name: str = "abstract"

    @abstractmethod
    def ensure_bucket(self, bucket: str) -> None:
        """Create the bucket if it does not exist."""

    @abstractmethod
    def put_object(
        self, bucket: str, key: str, data: bytes, metadata: dict[str, str] | None = None
    ) -> ObjectInfo: ...

    @abstractmethod
    def get_object(self, bucket: str, key: str) -> tuple[bytes, ObjectInfo]:
        """Raise ObjectNotFound / BucketNotFound when missing."""

    @abstractmethod
    def head_object(self, bucket: str, key: str) -> ObjectInfo:
        """Metadata only; raise ObjectNotFound when missing."""

    @abstractmethod
    def delete_object(self, bucket: str, key: str) -> None:
        """Raise ObjectNotFound when missing."""

    @abstractmethod
    def list_objects(
        self, bucket: str, prefix: str = "", limit: int = 1000, start_after: str = ""
    ) -> list[ObjectInfo]:
        """Objects sorted by key, filtered by ``prefix``, with keys > ``start_after``."""

    def validate_bucket_name(self, bucket: str) -> None:
        """Raise :class:`InvalidName` if ``bucket`` is not usable on this backend.

        The default accepts every name :func:`validate_bucket` accepts; backends with a
        stricter limit (e.g. S3 with a bucket prefix) override it.
        """
        validate_bucket(bucket)

    def healthy(self) -> bool:
        return True
