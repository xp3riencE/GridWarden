"""Filesystem storage backend (development, tests and single-node deployments).

On-disk layout::

    <root>/<bucket>/<key>                      object bytes (already encrypted by the gateway)
    <root>/.gw-meta/<bucket>/<sha256(key)>.json   sidecar metadata {"key": ..., "metadata": {...}}
    <root>/.gw-tmp/                           staging area for atomic writes

Versions up to 0.1.0 (named JyuneslyMer) used ``.jym-meta`` / ``.jym-tmp``. Sidecars in
the legacy metadata directory are still read (and removed together with their object), so
objects written by those versions stay readable, listable and deletable; new metadata is
only written below ``.gw-meta``.

Valid bucket names must start with ``[a-z0-9]``, so the dot-prefixed internal
directories can never collide with a bucket, and metadata files are named by a
hash of the key, so they can never collide with object keys either.

Every path is checked twice: names go through :func:`validate_bucket` /
:func:`validate_key`, and the fully resolved path (symlinks followed) must stay
inside the bucket directory. Object files are opened with ``O_NOFOLLOW``.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import json
import logging
import os
import stat
import tempfile
import threading
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

from gridwarden.storage.base import (
    BucketNotFound,
    InvalidName,
    ObjectInfo,
    ObjectNotFound,
    StorageBackend,
    StorageError,
    validate_bucket,
    validate_key,
)

logger = logging.getLogger(__name__)

META_DIR = ".gw-meta"
TMP_DIR = ".gw-tmp"
# Internal directories of v0.1.0: metadata is read from here as a fallback, never written.
LEGACY_META_DIR = ".jym-meta"
LEGACY_TMP_DIR = ".jym-tmp"
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_BINARY = getattr(os, "O_BINARY", 0)
_MAX_META_BYTES = 64 * 1024
_MAX_NAME_BYTES = 255  # NAME_MAX on common filesystems
_DEFAULT_PATH_MAX = 4096  # PATH_MAX on Linux
_PATH_MARGIN = 128  # room for temp-file names and the metadata sidecar


def _path_max(root: Path) -> int:
    try:
        return int(os.pathconf(root, "PC_PATH_MAX"))
    except (AttributeError, OSError, ValueError):
        return _DEFAULT_PATH_MAX


def _validate_metadata(metadata: dict[str, str] | None) -> dict[str, str]:
    if metadata is None:
        return {}
    if not isinstance(metadata, dict):
        raise InvalidName("metadata must be a mapping of strings")
    clean: dict[str, str] = {}
    for k, v in metadata.items():
        if not isinstance(k, str) or not isinstance(v, str) or not k:
            raise InvalidName("metadata keys and values must be non-empty strings")
        clean[k] = v
    return clean


def _os_error(exc: OSError, message: str) -> StorageError:
    """Map an unexpected ``OSError`` onto the storage error hierarchy."""
    if exc.errno == errno.ENAMETOOLONG:
        return InvalidName("object key too long for the local backend")
    return StorageError(message)


class LocalStorage(StorageBackend):
    """Stores objects as files below ``root``."""

    name = "local"

    def __init__(self, root: Path) -> None:
        root = Path(root)
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._root = root.resolve(strict=True)
        self._meta_root = self._root / META_DIR
        self._tmp_root = self._root / TMP_DIR
        self._meta_root.mkdir(exist_ok=True, mode=0o700)
        self._tmp_root.mkdir(exist_ok=True, mode=0o700)
        self._legacy_meta_root = self._root / LEGACY_META_DIR
        # The legacy staging area only ever held in-flight temporary files; drop it if empty.
        with contextlib.suppress(OSError):
            (self._root / LEGACY_TMP_DIR).rmdir()
        self._max_path_bytes = max(256, _path_max(self._root) - _PATH_MARGIN)
        # Serialises mutations so directory pruning cannot race with writes.
        self._lock = threading.RLock()

    @property
    def root(self) -> Path:
        return self._root

    # ------------------------------------------------------------------ paths
    def _bucket_dir(self, bucket: str) -> Path:
        validate_bucket(bucket)
        path = self._root / bucket
        if path.is_symlink():
            raise InvalidName(f"bucket path escapes storage root: {bucket!r}")
        return path

    def _require_bucket(self, bucket: str) -> Path:
        path = self._bucket_dir(bucket)
        if not path.is_dir():
            raise BucketNotFound(bucket)
        return path

    def _object_path(self, bucket_dir: Path, key: str) -> Path:
        validate_key(key)
        if any(len(part.encode("utf-8")) > _MAX_NAME_BYTES for part in key.split("/")):
            raise InvalidName("object key component too long for the local backend")
        path = bucket_dir / key
        if len(os.fsencode(path)) > self._max_path_bytes:
            # Valid key, but root + bucket + key would exceed PATH_MAX (ENAMETOOLONG).
            raise InvalidName("object key too long for the local backend")
        resolved = path.resolve(strict=False)
        if resolved == bucket_dir or not resolved.is_relative_to(bucket_dir.resolve()):
            raise InvalidName(f"object key escapes bucket: {key!r}")
        if resolved != path:
            # Some component is a symlink (even if it points inside the bucket).
            raise InvalidName(f"object key traverses a symlink: {key!r}")
        return path

    def _meta_path(self, bucket: str, key: str, *, legacy: bool = False) -> Path:
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        meta_root = self._legacy_meta_root if legacy else self._meta_root
        return meta_root / bucket / f"{digest}.json"

    def _unlink_meta(self, bucket: str, key: str) -> None:
        """Remove the metadata sidecar of an object, including a legacy (v0.1.0) one."""
        for legacy in (False, True):
            with contextlib.suppress(FileNotFoundError, NotADirectoryError):
                self._meta_path(bucket, key, legacy=legacy).unlink()

    # --------------------------------------------------------------- helpers
    def _atomic_write(self, target: Path, data: bytes) -> None:
        fd, tmp_name = tempfile.mkstemp(dir=self._tmp_root, prefix="obj-")
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, target)
        finally:
            with contextlib.suppress(FileNotFoundError):
                tmp.unlink()

    def _read_meta(self, bucket: str, key: str) -> dict[str, str]:
        for legacy in (False, True):
            try:
                fd = os.open(
                    self._meta_path(bucket, key, legacy=legacy),
                    os.O_RDONLY | _O_NOFOLLOW | _O_BINARY,
                )
            except (FileNotFoundError, NotADirectoryError):
                continue  # fall back to the legacy sidecar location
            except OSError as exc:
                logger.warning("cannot open metadata for %s/%s: %s", bucket, key, exc.strerror)
                return {}
            return self._parse_meta(fd, bucket, key)
        return {}

    def _parse_meta(self, fd: int, bucket: str, key: str) -> dict[str, str]:
        with os.fdopen(fd, "rb") as fh:
            raw = fh.read(_MAX_META_BYTES + 1)
        try:
            if len(raw) > _MAX_META_BYTES:
                raise ValueError("metadata too large")
            doc = json.loads(raw)
            if doc.get("key") != key:
                raise ValueError("metadata key mismatch")
            return _validate_metadata(doc.get("metadata") or {})
        except (ValueError, AttributeError, InvalidName):
            logger.warning("ignoring corrupt metadata for %s/%s", bucket, key)
            return {}

    def _info(self, bucket: str, key: str, st: os.stat_result) -> ObjectInfo:
        return ObjectInfo(
            bucket=bucket,
            key=key,
            size=st.st_size,
            last_modified=datetime.fromtimestamp(st.st_mtime, UTC),
            metadata=self._read_meta(bucket, key),
        )

    def _stat_object(self, bucket: str, key: str) -> tuple[Path, os.stat_result]:
        bucket_dir = self._require_bucket(bucket)
        path = self._object_path(bucket_dir, key)
        try:
            st = path.lstat()
        except (FileNotFoundError, NotADirectoryError) as exc:
            raise ObjectNotFound(f"{bucket}/{key}") from exc
        except OSError as exc:
            raise _os_error(exc, f"failed to stat {bucket}/{key}") from exc
        if not stat.S_ISREG(st.st_mode):
            raise ObjectNotFound(f"{bucket}/{key}")
        return path, st

    def _prune_empty_dirs(self, start: Path, stop: Path) -> None:
        current = start
        while current != stop and current.is_relative_to(stop):
            try:
                current.rmdir()
            except OSError:
                return
            current = current.parent

    # ------------------------------------------------------------ interface
    def ensure_bucket(self, bucket: str) -> None:
        path = self._bucket_dir(bucket)
        with self._lock:
            path.mkdir(exist_ok=True, mode=0o700)
            (self._meta_root / bucket).mkdir(exist_ok=True, mode=0o700)

    def bucket_exists(self, bucket: str) -> bool:
        return self._bucket_dir(bucket).is_dir()

    def put_object(
        self, bucket: str, key: str, data: bytes, metadata: dict[str, str] | None = None
    ) -> ObjectInfo:
        """Write an object atomically. Raises ``BucketNotFound`` if the bucket is missing."""
        meta = _validate_metadata(metadata)
        data = bytes(data)
        with self._lock:
            bucket_dir = self._require_bucket(bucket)
            path = self._object_path(bucket_dir, key)
            try:
                path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            except (FileExistsError, NotADirectoryError) as exc:
                raise InvalidName(f"object key conflicts with an existing object: {key!r}") from exc
            except OSError as exc:
                raise _os_error(exc, f"failed to write {bucket}/{key}") from exc
            try:
                # Re-check after creating directories (defence against concurrent symlink
                # swaps).
                path = self._object_path(bucket_dir, key)
                if path.is_dir():
                    raise InvalidName(f"object key conflicts with an existing prefix: {key!r}")
            except (InvalidName, OSError) as exc:
                # Do not leave the directories created above behind.
                self._prune_empty_dirs(path.parent, bucket_dir)
                if isinstance(exc, InvalidName):
                    raise
                raise _os_error(exc, f"failed to write {bucket}/{key}") from exc

            meta_path = self._meta_path(bucket, key)
            meta_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            try:
                if meta:
                    doc = json.dumps({"key": key, "metadata": meta}).encode("utf-8")
                    if len(doc) > _MAX_META_BYTES:
                        raise InvalidName("metadata too large")
                    self._atomic_write(meta_path, doc)
                else:
                    with contextlib.suppress(FileNotFoundError):
                        meta_path.unlink()
                # A sidecar left by v0.1.0 must not resurface for the overwritten object.
                with contextlib.suppress(FileNotFoundError, NotADirectoryError):
                    self._meta_path(bucket, key, legacy=True).unlink()
                self._atomic_write(path, data)
            except OSError as exc:
                if exc.errno == errno.ENAMETOOLONG:
                    raise InvalidName("object key component too long") from exc
                raise StorageError(f"failed to write {bucket}/{key}") from exc
            st = path.lstat()
        return ObjectInfo(
            bucket=bucket,
            key=key,
            size=st.st_size,
            last_modified=datetime.fromtimestamp(st.st_mtime, UTC),
            metadata=meta,
        )

    def get_object(self, bucket: str, key: str) -> tuple[bytes, ObjectInfo]:
        path, _ = self._stat_object(bucket, key)
        try:
            fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW | _O_BINARY)
        except (FileNotFoundError, NotADirectoryError) as exc:
            raise ObjectNotFound(f"{bucket}/{key}") from exc
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise InvalidName(f"object key traverses a symlink: {key!r}") from exc
            raise StorageError(f"failed to read {bucket}/{key}") from exc
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise ObjectNotFound(f"{bucket}/{key}")
            data = fh.read()
        return data, self._info(bucket, key, st)

    def head_object(self, bucket: str, key: str) -> ObjectInfo:
        _, st = self._stat_object(bucket, key)
        return self._info(bucket, key, st)

    def delete_object(self, bucket: str, key: str) -> None:
        with self._lock:
            path, _ = self._stat_object(bucket, key)
            try:
                path.unlink()
            except FileNotFoundError as exc:
                raise ObjectNotFound(f"{bucket}/{key}") from exc
            self._unlink_meta(bucket, key)
            self._prune_empty_dirs(path.parent, self._root / bucket)

    def _walk_keys(self, bucket_dir: Path, start: Path) -> Iterator[str]:
        for dirpath, dirnames, filenames in os.walk(start, followlinks=False):
            current = Path(dirpath)
            dirnames[:] = [d for d in dirnames if not (current / d).is_symlink()]
            for name in filenames:
                full = current / name
                try:
                    st = full.lstat()
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode):
                    yield full.relative_to(bucket_dir).as_posix()

    def list_objects(
        self, bucket: str, prefix: str = "", limit: int = 1000, start_after: str = ""
    ) -> list[ObjectInfo]:
        """Objects sorted by key, filtered by ``prefix``, with keys > ``start_after``,
        at most ``limit`` entries."""
        if limit < 0:
            raise ValueError("limit must be >= 0")
        if not isinstance(prefix, str) or "\x00" in prefix or "\\" in prefix:
            raise InvalidName("invalid prefix")
        if not isinstance(start_after, str) or "\x00" in start_after:
            raise InvalidName("invalid start_after")
        bucket_dir = self._require_bucket(bucket)
        if limit == 0:
            return []

        # Narrow the walk to the deepest directory implied by the prefix.
        start = bucket_dir
        dir_part = prefix.rsplit("/", 1)[0] if "/" in prefix else ""
        if dir_part:
            try:
                validate_key(dir_part)
                start = self._object_path(bucket_dir, dir_part)
            except InvalidName:
                return []
            if not start.is_dir() or start.is_symlink():
                return []

        keys = sorted(
            k for k in self._walk_keys(bucket_dir, start)
            if k.startswith(prefix) and k > start_after
        )
        result: list[ObjectInfo] = []
        for key in keys:
            if len(result) >= limit:
                break
            try:
                st = (bucket_dir / key).lstat()
            except OSError:
                continue  # deleted concurrently
            result.append(self._info(bucket, key, st))
        return result

    def healthy(self) -> bool:
        return self._root.is_dir() and os.access(self._root, os.W_OK)
