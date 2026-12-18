"""The protected request pipeline behind every ``/v1`` call.

Order of checks (see the README / API contract):

1. resolve the client (IP, country, user agent);
2. refuse banned source IPs;
3. authenticate the API key - every failure is recorded as an ``AUTH`` event and fed to
   the detection engine, so brute force and credential stuffing are detected and banned;
4. refuse banned principals;
5. validate names and the key's bucket allow-list;
6. build the :class:`AccessEvent` (payload entropy for writes, plaintext size for reads,
   read-only lockdown for writes/deletes);
7. evaluate, persist and respond (``engine.evaluate`` -> ``db.record_event`` ->
   ``responder.respond``);
8. on BLOCK refuse with 403 *before* touching storage, else perform the storage
   operation (envelope encryption with ``aad = "<bucket>/<key>"``).

Containment state (bans, key revocation, bucket lockdown) is re-checked immediately
before every mutating storage operation (:meth:`Gateway.recheck_access`), not only in
step 2-5: an upload authorised before its body arrived must not land after the key was
revoked, the source banned or the bucket locked while the body was in transit.

Every method here is synchronous and runs in the threadpool.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass

from starlette.datastructures import Headers

from ..crypto import MIN_BLOB_LEN, DecryptionError, shannon_entropy
from ..models import (
    AccessEvent,
    Action,
    ApiKey,
    AttackType,
    Ban,
    Detection,
    Verdict,
)
from ..persistence import Database
from ..storage import (
    BucketNotFound,
    InvalidName,
    ObjectInfo,
    ObjectNotFound,
    StorageError,
    validate_bucket,
    validate_key,
)
from . import errors as E
from .errors import GatewayError
from .security import ClientInfo, extract_api_key
from .services import Services

__all__ = [
    "META_CONTENT_SHA256",
    "META_FORMAT",
    "META_PLAINTEXT_SIZE",
    "AuthContext",
    "Gateway",
    "object_aad",
    "stored_metadata",
]

logger = logging.getLogger(__name__)

ANONYMOUS = "anonymous"
META_PLAINTEXT_SIZE = "gw-plaintext-size"
META_FORMAT = "gw-format"
FORMAT_VERSION = "envelope-v1"
# Names written by v0.1.0 (when the project was named JyuneslyMer). Objects carrying them
# stay fully usable: see stored_metadata(), which maps them onto the current names.
LEGACY_META_PLAINTEXT_SIZE = "jym-plaintext-size"
LEGACY_META_FORMAT = "jym-format"
_LEGACY_META_NAMES = {
    LEGACY_META_PLAINTEXT_SIZE: META_PLAINTEXT_SIZE,
    LEGACY_META_FORMAT: META_FORMAT,
}
# Legacy name only, never written: an unkeyed hash of the plaintext in clear-text metadata
# lets anyone who can read the storage confirm guesses about the content (and see which
# objects are equal). AES-GCM with the path-bound AAD already authenticates the plaintext.
# Kept so pre-0.1.0 objects' metadata can be recognised; it is ignored on read.
META_CONTENT_SHA256 = "jym-content-sha256"
MAX_PREFIX_LEN = 1024


def stored_metadata(metadata: Mapping[str, str]) -> dict[str, str]:
    """Object metadata with the v0.1.0 names (``jym-*``) mapped onto the current ones.

    Current (``gw-*``) entries win when both are present; unrelated entries are kept.
    """
    result = {k: v for k, v in metadata.items() if k not in _LEGACY_META_NAMES}
    for legacy, current in _LEGACY_META_NAMES.items():
        if legacy in metadata and current not in result:
            result[current] = metadata[legacy]
    return result


def object_aad(bucket: str, key: str) -> bytes:
    """Additional authenticated data binding a ciphertext blob to its object path."""
    return f"{bucket}/{key}".encode()


@dataclass(frozen=True, slots=True)
class AuthContext:
    """An authenticated, authorised request target."""

    client: ClientInfo
    key: ApiKey
    bucket: str
    object_key: str | None

    @property
    def principal(self) -> str:
        return self.key.key_id


def _safe_bucket(bucket: str | None) -> str:
    """The bucket name for event records: only valid names are stored verbatim."""
    if not bucket:
        return ""
    try:
        validate_bucket(bucket)
    except InvalidName:
        return ""
    return bucket


def _safe_key(key: str | None) -> str | None:
    if not key:
        return None
    try:
        validate_key(key)
    except InvalidName:
        return None
    return key


def _attack_from_ban(ban: Ban) -> AttackType:
    tail = ban.reason.rsplit(":", 1)[-1].strip()
    try:
        return AttackType(tail)
    except ValueError:
        return AttackType.NORMAL


def _plaintext_size(info: ObjectInfo) -> int:
    """Plaintext size derived from the stored blob size (``ObjectInfo.size``).

    The envelope has a fixed overhead (header + GCM tag), so for every blob that decrypts
    ``plaintext = len(blob) - MIN_BLOB_LEN``. This is authenticated by construction (a blob
    of another length fails decryption), works for S3 listings (``ListObjectsV2`` returns
    no user metadata) and cannot be skewed by editing the unauthenticated
    ``gw-plaintext-size`` metadata at the storage layer. Blobs shorter than the envelope
    overhead were not written by the gateway and are reported with their raw size.
    """
    if info.size >= MIN_BLOB_LEN:
        return info.size - MIN_BLOB_LEN
    return info.size


class Gateway:
    """Synchronous request pipeline; one instance per request (cheap)."""

    def __init__(self, services: Services) -> None:
        self.s = services

    # ------------------------------------------------------------------ helpers
    @property
    def db(self) -> Database:
        return self.s.db

    def _event(
        self,
        client: ClientInfo,
        principal: str,
        action: Action,
        bucket: str,
        object_key: str | None,
        *,
        success: bool = True,
        nbytes: int = 0,
        entropy: float | None = None,
    ) -> AccessEvent:
        return AccessEvent(
            timestamp=self.s.clock(),
            principal=principal,
            source_ip=client.ip,
            user_agent=client.user_agent,
            action=action,
            bucket=bucket,
            object_key=object_key,
            bytes_transferred=max(0, nbytes),
            success=success,
            country=client.country,
            payload_entropy=entropy,
        )

    def process(self, event: AccessEvent) -> Detection:
        """Evaluate, persist and respond. Raises 403 on BLOCK (fail closed on errors)."""
        try:
            detection = self.s.engine.evaluate(event)
        except Exception:
            logger.exception("detection failed for event %s: refusing request", event.event_id)
            try:
                self.db.record_event(event, None)
            except Exception:
                logger.exception("could not record event %s", event.event_id)
            raise GatewayError(503, "security check unavailable", event_id=event.event_id) from None
        self.db.record_event(event, detection)
        try:
            self.s.responder.respond(event, detection)
        except Exception:  # the responder is defensive already; never skip the verdict
            logger.exception("responder failed for event %s", event.event_id)
        if detection.verdict is Verdict.BLOCK:
            logger.warning(
                "blocked %s by principal=%s ip=%s (event %s)",
                event.action.value,
                event.principal,
                event.source_ip,
                event.event_id,
            )
            raise GatewayError(403, E.BLOCKED, event_id=event.event_id)
        return detection

    def _fail(self, event: AccessEvent, status: int, error: str) -> GatewayError:
        """Record a failed event (it may itself trigger a block) and build the error."""
        self.process(event)  # raises 403 if this failure tips the engine into BLOCK
        return GatewayError(status, error)

    def _deny_banned(self, event: AccessEvent, ban: Ban) -> GatewayError:
        """Refuse a request from a banned source without re-evaluating it."""
        event.success = False
        detection = Detection(
            event_id=event.event_id,
            risk_score=100.0,
            verdict=Verdict.BLOCK,
            attack_type=_attack_from_ban(ban),
            reasons=[f"active {ban.kind.value} ban {ban.ban_id}"],
        )
        try:
            self.db.record_event(event, detection)
        except Exception:
            logger.exception("could not record banned request %s", event.event_id)
        return GatewayError(403, E.BLOCKED, event_id=event.event_id)

    # ------------------------------------------------------------------ steps 1-5
    def authorize(
        self,
        client: ClientInfo,
        headers: Headers,
        action: Action,
        bucket: str,
        object_key: str | None,
    ) -> AuthContext:
        """Steps 2-5. Returns the context or raises :class:`GatewayError`."""
        rec_bucket, rec_key = _safe_bucket(bucket), _safe_key(object_key)
        raw_key = extract_api_key(headers)
        parsed_id = Database.parse_key_id(raw_key) if raw_key else None

        # 2. banned source IP
        ban = self.s.responder.check_access("", client.ip)
        if ban is not None:
            raise self._deny_banned(
                self._event(client, parsed_id or ANONYMOUS, action, rec_bucket, rec_key), ban
            )

        # 3. authentication
        record = self.db.verify_api_key(raw_key) if raw_key else None
        if record is None or record.revoked:
            principal = record.key_id if record is not None else (parsed_id or ANONYMOUS)
            event = self._event(client, principal, Action.AUTH, rec_bucket, rec_key, success=False)
            raise self._fail(event, 401, E.AUTH_REQUIRED)

        # 4. banned principal
        ban = self.s.responder.check_access(record.key_id, client.ip)
        if ban is not None:
            raise self._deny_banned(
                self._event(client, record.key_id, action, rec_bucket, rec_key), ban
            )

        # 5. names and bucket allow-list
        try:
            validate_bucket(bucket)
            # Backend-specific limits (e.g. the S3 bucket prefix shortens the usable name).
            check_name = getattr(self.s.storage, "validate_bucket_name", None)
            if callable(check_name):
                check_name(bucket)
            if object_key is not None:
                validate_key(object_key)
        except InvalidName:
            event = self._event(client, record.key_id, action, rec_bucket, rec_key, success=False)
            raise self._fail(event, 400, E.INVALID_NAME) from None
        if record.allowed_buckets and bucket not in record.allowed_buckets:
            event = self._event(client, record.key_id, action, bucket, object_key, success=False)
            raise self._fail(event, 403, E.ACCESS_DENIED)
        return AuthContext(client=client, key=record, bucket=bucket, object_key=object_key)

    # ------------------------------------------------------------------ shared checks
    def _bucket_exists(self, bucket: str) -> bool:
        probe = getattr(self.s.storage, "bucket_exists", None)
        if not callable(probe):
            return True  # the operation itself reports a missing bucket
        try:
            return bool(probe(bucket))
        except InvalidName:
            raise GatewayError(400, E.INVALID_NAME) from None
        except StorageError:
            logger.exception("bucket existence check failed")
            raise GatewayError(502, "storage backend error") from None

    def _require_unlocked(self, ctx: AuthContext, action: Action) -> None:
        if self.db.is_bucket_locked(ctx.bucket):
            event = self._event(
                ctx.client, ctx.principal, action, ctx.bucket, ctx.object_key, success=False
            )
            raise self._fail(event, 423, E.BUCKET_LOCKED)

    def _require_bucket(self, ctx: AuthContext, action: Action) -> None:
        if not self._bucket_exists(ctx.bucket):
            event = self._event(
                ctx.client, ctx.principal, action, ctx.bucket, ctx.object_key, success=False
            )
            raise self._fail(event, 404, E.NOT_FOUND)

    def recheck_access(self, ctx: AuthContext, action: Action) -> None:
        """Re-verify containment state right before a mutating storage operation.

        ``authorize`` ran before the request body was read; in the meantime the key may
        have been revoked, the principal or source IP banned, or the bucket locked (by an
        operator or by the responder reacting to another request). Raises 403 (ban),
        401 (revoked / deleted key) or 423 (locked bucket).
        """
        ban = self.s.responder.check_access(ctx.principal, ctx.client.ip)
        if ban is not None:
            raise self._deny_banned(
                self._event(ctx.client, ctx.principal, action, ctx.bucket, ctx.object_key), ban
            )
        record = self.db.get_api_key(ctx.principal)
        if record is None or record.revoked:
            event = self._event(
                ctx.client, ctx.principal, Action.AUTH, ctx.bucket, ctx.object_key, success=False
            )
            raise self._fail(event, 401, E.AUTH_REQUIRED)
        if action in (Action.WRITE, Action.DELETE):
            self._require_unlocked(ctx, action)

    @staticmethod
    def _storage_error(exc: StorageError) -> GatewayError:
        if isinstance(exc, ObjectNotFound | BucketNotFound):
            return GatewayError(404, E.NOT_FOUND)
        if isinstance(exc, InvalidName):
            return GatewayError(400, E.INVALID_NAME)
        logger.error("storage backend error: %s", type(exc).__name__)
        return GatewayError(502, "storage backend error")

    # ------------------------------------------------------------------ operations
    def create_bucket(self, ctx: AuthContext) -> None:
        self._require_unlocked(ctx, Action.WRITE)
        self.process(self._event(ctx.client, ctx.principal, Action.WRITE, ctx.bucket, None))
        self.recheck_access(ctx, Action.WRITE)
        try:
            self.s.storage.ensure_bucket(ctx.bucket)
        except StorageError as exc:
            raise self._storage_error(exc) from None

    def precheck_write(self, ctx: AuthContext, content_length: int | None) -> None:
        """Checks that need no body: lockdown, declared size, bucket existence."""
        self._require_unlocked(ctx, Action.WRITE)
        if content_length is not None and content_length > self.s.settings.max_object_size:
            self.reject_too_large(ctx)
        self._require_bucket(ctx, Action.WRITE)

    def reject_too_large(self, ctx: AuthContext) -> None:
        event = self._event(
            ctx.client, ctx.principal, Action.WRITE, ctx.bucket, ctx.object_key, success=False
        )
        raise self._fail(event, 413, E.TOO_LARGE)

    def write_object(self, ctx: AuthContext, plaintext: bytes | bytearray) -> int:
        assert ctx.object_key is not None
        if len(plaintext) > self.s.settings.max_object_size:
            self.reject_too_large(ctx)
        # The body may have taken a long time to arrive: containment applied meanwhile wins.
        self.recheck_access(ctx, Action.WRITE)
        event = self._event(
            ctx.client,
            ctx.principal,
            Action.WRITE,
            ctx.bucket,
            ctx.object_key,
            nbytes=len(plaintext),
            entropy=shannon_entropy(plaintext),
        )
        self.process(event)
        blob = self.s.cipher.encrypt(plaintext, aad=object_aad(ctx.bucket, ctx.object_key))
        metadata = {
            META_PLAINTEXT_SIZE: str(len(plaintext)),
            META_FORMAT: FORMAT_VERSION,
        }
        # Close the remaining gap: containment triggered by a concurrent request while
        # this one was being evaluated and encrypted.
        self.recheck_access(ctx, Action.WRITE)
        try:
            self.s.storage.put_object(ctx.bucket, ctx.object_key, blob, metadata)
        except StorageError as exc:
            raise self._storage_error(exc) from None
        return len(plaintext)

    def read_object(self, ctx: AuthContext) -> bytes:
        assert ctx.object_key is not None
        try:
            info = self.s.storage.head_object(ctx.bucket, ctx.object_key)
        except (ObjectNotFound, BucketNotFound):
            event = self._event(
                ctx.client, ctx.principal, Action.READ, ctx.bucket, ctx.object_key, success=False
            )
            raise self._fail(event, 404, E.NOT_FOUND) from None
        except StorageError as exc:
            raise self._storage_error(exc) from None
        size = _plaintext_size(info)
        self.process(
            self._event(
                ctx.client, ctx.principal, Action.READ, ctx.bucket, ctx.object_key, nbytes=size
            )
        )
        try:
            blob, info = self.s.storage.get_object(ctx.bucket, ctx.object_key)
        except StorageError as exc:
            raise self._storage_error(exc) from None
        stored_format = stored_metadata(info.metadata).get(META_FORMAT)
        if stored_format is not None and stored_format != FORMAT_VERSION:
            logger.warning(
                "%s/%s has unknown format %r; trying %s",
                ctx.bucket, ctx.object_key, stored_format, FORMAT_VERSION,
            )
        try:
            plaintext = self.s.cipher.decrypt(blob, aad=object_aad(ctx.bucket, ctx.object_key))
        except DecryptionError:
            logger.error(
                "integrity failure: %s/%s could not be decrypted (tampered, swapped "
                "or not written through the gateway)",
                ctx.bucket,
                ctx.object_key,
            )
            raise GatewayError(500, E.INTERNAL) from None
        return plaintext

    def delete_object(self, ctx: AuthContext) -> None:
        assert ctx.object_key is not None
        self._require_unlocked(ctx, Action.DELETE)
        try:
            self.s.storage.head_object(ctx.bucket, ctx.object_key)
        except (ObjectNotFound, BucketNotFound):
            event = self._event(
                ctx.client, ctx.principal, Action.DELETE, ctx.bucket, ctx.object_key, success=False
            )
            raise self._fail(event, 404, E.NOT_FOUND) from None
        except StorageError as exc:
            raise self._storage_error(exc) from None
        self.process(
            self._event(ctx.client, ctx.principal, Action.DELETE, ctx.bucket, ctx.object_key)
        )
        self.recheck_access(ctx, Action.DELETE)
        try:
            self.s.storage.delete_object(ctx.bucket, ctx.object_key)
        except StorageError as exc:
            raise self._storage_error(exc) from None

    def list_objects(
        self, ctx: AuthContext, prefix: str, limit: int, start_after: str = ""
    ) -> list[ObjectInfo]:
        if (len(prefix) > MAX_PREFIX_LEN or "\x00" in prefix or "\\" in prefix
                or len(start_after) > MAX_PREFIX_LEN or "\x00" in start_after):
            event = self._event(
                ctx.client, ctx.principal, Action.LIST, ctx.bucket, None, success=False
            )
            raise self._fail(event, 400, "invalid prefix")
        self._require_bucket(ctx, Action.LIST)
        self.process(self._event(ctx.client, ctx.principal, Action.LIST, ctx.bucket, None))
        try:
            if start_after:
                return self.s.storage.list_objects(
                    ctx.bucket, prefix=prefix, limit=limit, start_after=start_after
                )
            return self.s.storage.list_objects(ctx.bucket, prefix=prefix, limit=limit)
        except StorageError as exc:
            raise self._storage_error(exc) from None


def listing_size(info: ObjectInfo) -> int:
    """Size reported to clients: the plaintext size when the gateway recorded it."""
    return _plaintext_size(info)
