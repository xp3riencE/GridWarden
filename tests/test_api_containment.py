"""Regression tests for gateway defects found in review (containment, storage, listing)."""

from __future__ import annotations

import asyncio
import json
import logging
import warnings
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    from fastapi.testclient import TestClient

from jyuneslymer.api import create_app
from jyuneslymer.api.gateway import META_CONTENT_SHA256
from jyuneslymer.crypto import MIN_BLOB_LEN
from jyuneslymer.models import Ban, BanKind
from jyuneslymer.storage import InvalidName
from jyuneslymer.storage.local import META_DIR
from jyuneslymer.storage.s3 import S3Storage

from .test_api import ADMIN, HOME_IP, _settings, hdr, new_key, obj, services, setup_bucket

pytestmark = pytest.mark.filterwarnings("ignore::DeprecationWarning")

ORIGINAL = b"original quarterly report\n" * 20


@pytest.fixture
def make_client(tmp_path: Path) -> Iterator[Callable[..., TestClient]]:
    clients: list[TestClient] = []

    def factory(**overrides: Any) -> TestClient:
        data_dir = overrides.pop("data_dir", tmp_path / f"data{len(clients)}")
        c = TestClient(create_app(_settings(data_dir, **overrides)))
        c.__enter__()
        clients.append(c)
        return c

    yield factory
    for c in clients:
        c.__exit__(None, None, None)


@pytest.fixture
def client(make_client: Callable[..., TestClient]) -> TestClient:
    return make_client()


def _stored(client: TestClient, key: str, path: str = "report.txt") -> bytes:
    resp = client.get(obj("finance", path), headers=hdr(key))
    assert resp.status_code == 200, resp.text
    return resp.content


def _key_id(api_key: str) -> str:
    return api_key.split("_")[1]


def _slow_body(on_first_chunk: Callable[[], None]) -> Iterator[bytes]:
    yield b"WIPED-" * 10
    on_first_chunk()  # containment happens while the rest of the body is in transit
    yield b"\x00" * 500


# ------------------------------------------------------------------ SEC-1 / correctness F1
@pytest.mark.parametrize(
    ("containment", "status"),
    [("lock", 423), ("revoke", 401), ("ban_principal", 403), ("ban_ip", 403), ("all", 403)],
)
def test_upload_in_flight_cannot_outlive_containment(
    client: TestClient, containment: str, status: int
) -> None:
    key = new_key(client)
    setup_bucket(client, key)
    assert client.put(obj("finance", "report.txt"), content=ORIGINAL,
                      headers=hdr(key)).status_code == 201
    svc = services(client)
    now = datetime.now(UTC)

    def contain() -> None:
        if containment in ("lock", "all"):
            svc.db.lock_bucket("finance", "test: ransomware")
        if containment in ("revoke", "all"):
            svc.db.revoke_api_key(_key_id(key), "test: compromised")
        if containment in ("ban_principal", "all"):
            svc.db.add_ban(Ban(kind=BanKind.PRINCIPAL, value=_key_id(key), reason="test",
                               created_at=now, expires_at=now + timedelta(hours=1)))
        if containment in ("ban_ip", "all"):
            svc.db.add_ban(Ban(kind=BanKind.IP, value=HOME_IP, reason="test",
                               created_at=now, expires_at=now + timedelta(hours=1)))

    resp = client.put(obj("finance", "report.txt"), content=_slow_body(contain),
                      headers=hdr(key))
    assert resp.status_code == status, resp.text
    # The object was not overwritten (read it with a fresh key from another address).
    if containment in ("lock", "all"):
        svc.db.unlock_bucket("finance")
    reader = new_key(client, "auditor")
    resp = client.get(obj("finance", "report.txt"), headers=hdr(reader, ip="198.51.100.99"))
    assert resp.status_code == 200 and resp.content == ORIGINAL


def test_delete_and_bucket_creation_recheck_containment(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = new_key(client)
    setup_bucket(client, key)
    assert client.put(obj("finance", "report.txt"), content=ORIGINAL,
                      headers=hdr(key)).status_code == 201
    svc = services(client)
    real_process = type(svc.engine).evaluate

    def revoke_during_evaluation(engine: Any, event: Any) -> Any:
        detection = real_process(engine, event)
        svc.db.revoke_api_key(_key_id(key), "revoked concurrently")
        return detection

    monkeypatch.setattr(type(svc.engine), "evaluate", revoke_during_evaluation)
    assert client.delete(obj("finance", "report.txt"), headers=hdr(key)).status_code == 401
    assert client.put("/v1/buckets/other", headers=hdr(key)).status_code == 401
    monkeypatch.undo()
    assert svc.storage.head_object("finance", "report.txt").size > 0
    assert not svc.storage.bucket_exists("other")


# ------------------------------------------------------------------ SEC-2
def test_upload_buffer_budget_refuses_instead_of_exhausting_memory(
    make_client: Callable[..., TestClient],
) -> None:
    client = make_client(max_object_size=4096, max_buffered_upload_bytes=4096)
    key = new_key(client)
    setup_bucket(client, key)
    budget = services(client).upload_budget
    assert budget is not None and budget.limit == 4096
    assert budget.reserve(4000)  # other uploads in flight
    resp = client.put(obj("finance", "x.bin"), content=b"x" * 500, headers=hdr(key))
    assert resp.status_code == 503 and resp.headers["retry-after"] == "5"
    budget.release(4000)
    assert client.put(obj("finance", "x.bin"), content=b"x" * 500,
                      headers=hdr(key)).status_code == 201
    assert budget.used == 0  # everything reserved by finished uploads was released


def _raw_put(client: TestClient, key: str, path: str, messages: list[dict],
             delay: float = 0.0) -> list[dict]:
    """Drive the ASGI app directly, so body timing and disconnects are under our control."""
    headers = [(k.lower().encode(), v.encode()) for k, v in hdr(key).items()]
    headers.append((b"content-length", b"100"))
    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "PUT",
        "scheme": "http", "path": path, "raw_path": path.encode(), "query_string": b"",
        "headers": headers, "client": ("127.0.0.1", 5000), "server": ("testserver", 80),
        "root_path": "", "state": {},
    }
    queue = list(messages)
    sent: list[dict] = []

    async def receive() -> dict:
        if len(queue) < len(messages) and delay:
            await asyncio.sleep(delay)
        return queue.pop(0) if queue else {"type": "http.disconnect"}

    async def send(message: dict) -> None:
        sent.append(message)

    asyncio.run(client.app(scope, receive, send))
    return sent


def test_upload_body_timeout(make_client: Callable[..., TestClient]) -> None:
    client = make_client(upload_timeout_seconds=0.2)
    key = new_key(client)
    setup_bucket(client, key)
    sent = _raw_put(client, key, "/v1/buckets/finance/objects/slow.txt", [
        {"type": "http.request", "body": b"a" * 10, "more_body": True},
        {"type": "http.request", "body": b"b" * 90, "more_body": False},
    ], delay=0.6)
    assert sent[0]["status"] == 408
    assert client.get(obj("finance", "slow.txt"), headers=hdr(key)).status_code == 404


# ------------------------------------------------------------------ SEC-3 / SEC-4
def test_no_plaintext_hash_in_storage_metadata(client: TestClient) -> None:
    key = new_key(client)
    setup_bucket(client, key)
    secret = b"Approved salary: 85000 EUR"
    assert client.put(obj("finance", "offer.txt"), content=secret,
                      headers=hdr(key)).status_code == 201
    import hashlib

    digest = hashlib.sha256(secret).hexdigest()
    svc = services(client)
    info = svc.storage.head_object("finance", "offer.txt")
    assert META_CONTENT_SHA256 not in info.metadata
    root = svc.settings.resolved_local_storage_root
    sidecars = list((root / META_DIR / "finance").glob("*.json"))
    assert sidecars and all(digest not in p.read_text() for p in sidecars)
    assert _stored(client, key, "offer.txt") == secret


def test_sizes_come_from_the_authenticated_envelope_not_metadata(client: TestClient) -> None:
    key = new_key(client)
    setup_bucket(client, key)
    body = b"x" * 5000
    assert client.put(obj("finance", "big.txt"), content=body, headers=hdr(key)).status_code == 201
    svc = services(client)
    root = svc.settings.resolved_local_storage_root
    (sidecar,) = (root / META_DIR / "finance").glob("*.json")
    doc = json.loads(sidecar.read_text())
    doc["metadata"]["jym-plaintext-size"] = "0"  # storage-level tampering
    sidecar.write_text(json.dumps(doc))
    listing = client.get("/v1/buckets/finance/objects", headers=hdr(key)).json()["objects"]
    assert listing[0]["size"] == len(body)
    assert client.get(obj("finance", "big.txt"), headers=hdr(key)).content == body
    event = client.get("/admin/events?limit=1", headers=ADMIN).json()["events"][0]
    assert event["action"] == "read" and event["bytes_transferred"] == len(body)


# ------------------------------------------------------------------ correctness F2 / F3 (S3)
class FakeS3Client:
    """In-memory boto3 S3 client with S3 semantics (listings carry no user metadata)."""

    def __init__(self) -> None:
        from botocore.exceptions import ClientError

        self._error = ClientError
        self.buckets: dict[str, dict[str, tuple[bytes, dict[str, str]]]] = {}

    def _missing(self, op: str, code: str = "NoSuchBucket") -> Exception:
        return self._error({"Error": {"Code": code, "Message": code}}, op)

    def head_bucket(self, Bucket: str) -> dict:  # noqa: N803 - boto3 casing
        if Bucket not in self.buckets:
            raise self._error({"Error": {"Code": "404", "Message": "nf"}}, "HeadBucket")
        return {}

    def create_bucket(self, Bucket: str, **_: Any) -> dict:  # noqa: N803
        self.buckets.setdefault(Bucket, {})
        return {}

    def put_object(self, Bucket: str, Key: str, Body: bytes, Metadata: dict) -> dict:  # noqa: N803
        if Bucket not in self.buckets:
            raise self._missing("PutObject")
        self.buckets[Bucket][Key] = (bytes(Body), dict(Metadata))
        return {}

    def _get(self, bucket: str, key: str, op: str) -> tuple[bytes, dict[str, str]]:
        if bucket not in self.buckets:
            raise self._missing(op)
        if key not in self.buckets[bucket]:
            raise self._missing(op, "NoSuchKey" if op == "GetObject" else "404")
        return self.buckets[bucket][key]

    def head_object(self, Bucket: str, Key: str) -> dict:  # noqa: N803
        data, meta = self._get(Bucket, Key, "HeadObject")
        return {"ContentLength": len(data), "Metadata": meta,
                "LastModified": datetime(2025, 1, 1, tzinfo=UTC)}

    def get_object(self, Bucket: str, Key: str) -> dict:  # noqa: N803
        import io

        data, meta = self._get(Bucket, Key, "GetObject")

        class _Body(io.BytesIO):
            pass

        return {"Body": _Body(data), "ContentLength": len(data), "Metadata": meta,
                "LastModified": datetime(2025, 1, 1, tzinfo=UTC)}

    def delete_object(self, Bucket: str, Key: str) -> dict:  # noqa: N803
        self.buckets.get(Bucket, {}).pop(Key, None)
        return {}

    def list_objects_v2(self, Bucket: str, Prefix: str = "", MaxKeys: int = 1000,  # noqa: N803
                        ContinuationToken: str | None = None,  # noqa: N803
                        StartAfter: str = "") -> dict:  # noqa: N803
        if Bucket not in self.buckets:
            raise self._missing("ListObjectsV2")
        keys = sorted(k for k in self.buckets[Bucket] if k.startswith(Prefix))
        after = ContinuationToken or StartAfter
        keys = [k for k in keys if k > after]
        page, rest = keys[:MaxKeys], keys[MaxKeys:]
        return {
            # ListObjectsV2 never returns user metadata
            "Contents": [{"Key": k, "Size": len(self.buckets[Bucket][k][0]),
                          "LastModified": datetime(2025, 1, 1, tzinfo=UTC)} for k in page],
            "IsTruncated": bool(rest),
            "NextContinuationToken": page[-1] if rest else None,
        }

    def list_buckets(self) -> dict:
        return {"Buckets": [{"Name": b} for b in self.buckets]}


@pytest.fixture
def s3_client(make_client: Callable[..., TestClient]) -> TestClient:
    c = make_client()
    services(c).storage = S3Storage(None, "us-east-1", None, None, bucket_prefix="jym-",
                                    client=FakeS3Client())
    return c


def test_s3_listing_reports_plaintext_size(s3_client: TestClient) -> None:
    key = new_key(s3_client)
    setup_bucket(s3_client, key)
    resp = s3_client.put(obj("finance", "r.txt"), content=b"hello", headers=hdr(key))
    assert resp.json()["size"] == 5
    listing = s3_client.get("/v1/buckets/finance/objects", headers=hdr(key)).json()
    assert [(o["key"], o["size"]) for o in listing["objects"]] == [("r.txt", 5)]
    blob = services(s3_client).storage.head_object("finance", "r.txt")
    assert blob.size == 5 + MIN_BLOB_LEN


def test_s3_bucket_name_too_long_with_prefix_is_400_everywhere(
    s3_client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    key = new_key(s3_client)
    name = "b" * 61  # valid (3-63) on its own, 65 characters with the "jym-" prefix
    with caplog.at_level(logging.ERROR):
        assert s3_client.put(f"/v1/buckets/{name}", headers=hdr(key)).status_code == 400
        assert s3_client.put(obj(name, "x"), content=b"x", headers=hdr(key)).status_code == 400
        assert s3_client.get(f"/v1/buckets/{name}/objects", headers=hdr(key)).status_code == 400
        assert s3_client.get(obj(name, "x"), headers=hdr(key)).status_code == 400
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR]
    with pytest.raises(InvalidName):
        services(s3_client).storage.validate_bucket_name(name)


# ------------------------------------------------------------------ correctness F4
def test_overlong_path_is_400_and_leaves_no_directories(
    make_client: Callable[..., TestClient], tmp_path: Path
) -> None:
    client = make_client(local_storage_root=tmp_path / ("deep-" * 40))
    key = new_key(client)
    bucket = "b" * 63
    setup_bucket(client, key, bucket=bucket)
    long_key = "/".join(["\U0001f600" * 63] * 16)  # 1023 chars, ~4 KB of UTF-8
    for method in ("PUT", "GET", "DELETE"):
        resp = client.request(method, obj(bucket, long_key), content=b"x", headers=hdr(key))
        assert resp.status_code == 400, (method, resp.text)
    root = services(client).settings.resolved_local_storage_root
    assert list((root / bucket).iterdir()) == []


# ------------------------------------------------------------------ correctness F5
def test_listing_can_be_paged(client: TestClient) -> None:
    key = new_key(client)
    setup_bucket(client, key)
    for i in range(7):
        assert client.put(obj("finance", f"app/{i:05d}.log"), content=b"log",
                          headers=hdr(key)).status_code == 201
    seen: list[str] = []
    start_after = ""
    while True:
        page = client.get(
            f"/v1/buckets/finance/objects?prefix=app/&limit=3&start_after={start_after}",
            headers=hdr(key),
        ).json()
        seen += [o["key"] for o in page["objects"]]
        if not page["is_truncated"]:
            assert page["next_start_after"] is None
            break
        start_after = page["next_start_after"]
        assert start_after == seen[-1]
    assert seen == [f"app/{i:05d}.log" for i in range(7)]


def test_s3_listing_can_be_paged(s3_client: TestClient) -> None:
    key = new_key(s3_client)
    setup_bucket(s3_client, key)
    for i in range(5):
        s3_client.put(obj("finance", f"k{i}"), content=b"v", headers=hdr(key))
    page = s3_client.get("/v1/buckets/finance/objects?limit=2&start_after=k1",
                         headers=hdr(key)).json()
    assert [o["key"] for o in page["objects"]] == ["k2", "k3"]
    assert page["is_truncated"] is True and page["next_start_after"] == "k3"


# ------------------------------------------------------------------ correctness F7
def test_client_disconnect_during_upload_is_not_an_error(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    key = new_key(client)
    setup_bucket(client, key)
    with caplog.at_level(logging.INFO):
        sent = _raw_put(client, key, "/v1/buckets/finance/objects/trunc", [
            {"type": "http.request", "body": b"0123456789", "more_body": True},
            {"type": "http.disconnect"},
        ])
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR], caplog.text
    assert any("disconnected during upload" in r.getMessage() for r in caplog.records)
    assert sent and sent[0]["status"] == 400
    assert client.get(obj("finance", "trunc"), headers=hdr(key)).status_code == 404
