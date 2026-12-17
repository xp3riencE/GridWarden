from __future__ import annotations

import io
import os
from datetime import UTC, datetime
from pathlib import Path

import boto3
import pytest
from botocore.response import StreamingBody
from botocore.stub import ANY, Stubber

from jyuneslymer.config import Settings
from jyuneslymer.storage import (
    BucketNotFound,
    InvalidName,
    LocalStorage,
    ObjectNotFound,
    S3Storage,
    StorageBackend,
    StorageError,
    create_storage,
)
from jyuneslymer.storage.local import META_DIR, TMP_DIR

# --------------------------------------------------------------------------- local


@pytest.fixture
def store(tmp_path: Path) -> LocalStorage:
    s = LocalStorage(tmp_path / "root")
    s.ensure_bucket("data")
    return s


def test_local_round_trip(store: LocalStorage) -> None:
    info = store.put_object("data", "dir/sub/file.bin", b"\x01\x02\x03", {"content-type": "x/y"})
    assert info.size == 3 and info.key == "dir/sub/file.bin" and info.bucket == "data"
    data, got = store.get_object("data", "dir/sub/file.bin")
    assert data == b"\x01\x02\x03"
    assert got.size == 3
    assert got.metadata == {"content-type": "x/y"}
    assert got.last_modified is not None and got.last_modified.tzinfo is not None
    head = store.head_object("data", "dir/sub/file.bin")
    assert head.metadata == {"content-type": "x/y"} and head.size == 3
    assert (store.root / "data" / "dir" / "sub" / "file.bin").read_bytes() == b"\x01\x02\x03"


def test_local_overwrite_and_metadata_replace(store: LocalStorage) -> None:
    store.put_object("data", "k", b"one", {"a": "1"})
    store.put_object("data", "k", b"second")
    data, info = store.get_object("data", "k")
    assert data == b"second" and info.metadata == {}


def test_local_ensure_bucket_idempotent(store: LocalStorage) -> None:
    store.ensure_bucket("data")
    assert store.bucket_exists("data")
    assert not store.bucket_exists("other")


def test_local_missing_bucket_and_object(store: LocalStorage) -> None:
    with pytest.raises(BucketNotFound):
        store.get_object("nobucket", "k")
    with pytest.raises(BucketNotFound):
        store.put_object("nobucket", "k", b"x")
    with pytest.raises(BucketNotFound):
        store.list_objects("nobucket")
    with pytest.raises(ObjectNotFound):
        store.get_object("data", "missing")
    with pytest.raises(ObjectNotFound):
        store.head_object("data", "missing/deep")
    with pytest.raises(ObjectNotFound):
        store.delete_object("data", "missing")
    store.put_object("data", "dir/file", b"x")
    with pytest.raises(ObjectNotFound):  # a "directory" is not an object
        store.get_object("data", "dir")
    with pytest.raises(ObjectNotFound):  # path below a file
        store.get_object("data", "dir/file/below")


def test_local_delete_prunes_and_removes_metadata(store: LocalStorage) -> None:
    store.put_object("data", "a/b/c.txt", b"x", {"k": "v"})
    store.delete_object("data", "a/b/c.txt")
    with pytest.raises(ObjectNotFound):
        store.head_object("data", "a/b/c.txt")
    assert list((store.root / "data").iterdir()) == []
    assert list((store.root / META_DIR / "data").iterdir()) == []
    # recreate: metadata must not resurrect
    store.put_object("data", "a/b/c.txt", b"y")
    assert store.head_object("data", "a/b/c.txt").metadata == {}


def test_metadata_cannot_collide_with_keys(store: LocalStorage) -> None:
    store.put_object("data", "a", b"1", {"m": "a"})
    store.put_object("data", "a.json", b"2", {"m": "a.json"})
    assert store.head_object("data", "a").metadata == {"m": "a"}
    assert store.head_object("data", "a.json").metadata == {"m": "a.json"}
    assert [o.key for o in store.list_objects("data")] == ["a", "a.json"]


def test_internal_dirs_are_not_buckets(store: LocalStorage) -> None:
    with pytest.raises(InvalidName):
        store.ensure_bucket(META_DIR)
    with pytest.raises(InvalidName):
        store.ensure_bucket(TMP_DIR)


def test_list_sorted_prefix_limit(store: LocalStorage) -> None:
    keys = ["b.txt", "a.txt", "logs/2024/01.log", "logs/2024/02.log", "logs/2025/01.log", "z/y"]
    for k in keys:
        store.put_object("data", k, k.encode())
    assert [o.key for o in store.list_objects("data")] == sorted(keys)
    assert [o.key for o in store.list_objects("data", prefix="logs/2024")] == [
        "logs/2024/01.log",
        "logs/2024/02.log",
    ]
    assert [o.key for o in store.list_objects("data", prefix="logs/2024/0")] == [
        "logs/2024/01.log",
        "logs/2024/02.log",
    ]
    assert [o.key for o in store.list_objects("data", prefix="logs/")] == sorted(
        k for k in keys if k.startswith("logs/")
    )
    assert [o.key for o in store.list_objects("data", prefix="l")][0] == "logs/2024/01.log"
    assert [o.key for o in store.list_objects("data", limit=2)] == ["a.txt", "b.txt"]
    assert store.list_objects("data", limit=0) == []
    assert store.list_objects("data", prefix="nope/") == []
    assert store.list_objects("data", prefix="../") == []
    sizes = {o.key: o.size for o in store.list_objects("data")}
    assert sizes["z/y"] == 3
    with pytest.raises(ValueError):
        store.list_objects("data", limit=-1)


def test_list_ignores_temp_and_other_buckets(store: LocalStorage) -> None:
    store.ensure_bucket("other")
    store.put_object("other", "secret", b"s")
    store.put_object("data", "mine", b"m")
    (store.root / TMP_DIR / "obj-leftover").write_bytes(b"junk")
    assert [o.key for o in store.list_objects("data")] == ["mine"]


@pytest.mark.parametrize(
    "key",
    [
        "../x",
        "a/../../b",
        "a/../b",
        "/etc/passwd",
        "a\\..\\b",
        "..\\x",
        "a\x00b",
        "",
        ".",
        "..",
        "a//b",
        "a/./b",
        "x" * 1025,
    ],
)
def test_traversal_keys_rejected(store: LocalStorage, key: str) -> None:
    with pytest.raises(InvalidName):
        store.put_object("data", key, b"x")
    with pytest.raises(InvalidName):
        store.get_object("data", key)
    with pytest.raises(InvalidName):
        store.head_object("data", key)
    with pytest.raises(InvalidName):
        store.delete_object("data", key)


@pytest.mark.parametrize("bucket", ["..", "../x", "a/b", "UPPER", "a", "x" * 64, ".jym-meta"])
def test_bad_bucket_names_rejected(store: LocalStorage, bucket: str) -> None:
    with pytest.raises(InvalidName):
        store.ensure_bucket(bucket)
    with pytest.raises(InvalidName):
        store.get_object(bucket, "k")


def test_symlink_escape_rejected(store: LocalStorage, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_bytes(b"top secret")
    (store.root / "data" / "link").symlink_to(outside, target_is_directory=True)
    with pytest.raises(InvalidName):
        store.get_object("data", "link/secret.txt")
    with pytest.raises(InvalidName):
        store.put_object("data", "link/new.txt", b"x")
    with pytest.raises(InvalidName):
        store.delete_object("data", "link/secret.txt")
    assert not (outside / "new.txt").exists()
    assert (outside / "secret.txt").exists()
    # symlinked directories are not followed when listing
    assert store.list_objects("data") == []
    assert store.list_objects("data", prefix="link/") == []


def test_symlinked_file_rejected(store: LocalStorage, tmp_path: Path) -> None:
    target = tmp_path / "target.txt"
    target.write_bytes(b"outside")
    (store.root / "data" / "f").symlink_to(target)
    with pytest.raises(InvalidName):
        store.get_object("data", "f")
    assert store.list_objects("data") == []


def test_symlinked_bucket_rejected(tmp_path: Path) -> None:
    outside = tmp_path / "outside-bucket"
    outside.mkdir()
    (outside / "k").write_bytes(b"x")
    s = LocalStorage(tmp_path / "root")
    (s.root / "evil").symlink_to(outside, target_is_directory=True)
    with pytest.raises(InvalidName):
        s.get_object("evil", "k")
    with pytest.raises(InvalidName):
        s.list_objects("evil")


def test_key_conflicts(store: LocalStorage) -> None:
    store.put_object("data", "a", b"file")
    with pytest.raises(InvalidName):
        store.put_object("data", "a/b", b"x")
    store.put_object("data", "dir/x", b"x")
    with pytest.raises(InvalidName):
        store.put_object("data", "dir", b"x")
    assert store.get_object("data", "a")[0] == b"file"


def test_overlong_component(store: LocalStorage) -> None:
    with pytest.raises(InvalidName):
        store.put_object("data", "x" * 300, b"x")


def test_atomic_write_leaves_no_temp_files(store: LocalStorage) -> None:
    for i in range(5):
        store.put_object("data", f"k{i}", os.urandom(100), {"i": str(i)})
    assert list((store.root / TMP_DIR).iterdir()) == []


def test_local_unicode_keys(store: LocalStorage) -> None:
    store.put_object("data", "rapor/şirket-ğü.pdf", b"x")
    assert [o.key for o in store.list_objects("data", prefix="rapor/ş")] == ["rapor/şirket-ğü.pdf"]


def test_local_is_storage_backend(store: LocalStorage) -> None:
    assert isinstance(store, StorageBackend)
    assert store.name == "local"
    assert store.healthy()


# ------------------------------------------------------------------------------ s3


@pytest.fixture
def s3_client():
    return boto3.client(
        "s3",
        region_name="us-east-1",
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
    )


@pytest.fixture
def s3(s3_client) -> tuple[S3Storage, Stubber]:
    storage = S3Storage(None, "us-east-1", None, None, bucket_prefix="jym-", client=s3_client)
    stubber = Stubber(s3_client)
    stubber.activate()
    yield storage, stubber
    stubber.deactivate()


NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)


def test_s3_put_get(s3: tuple[S3Storage, Stubber]) -> None:
    storage, stub = s3
    stub.add_response(
        "put_object",
        {"ETag": '"abc"'},
        {"Bucket": "jym-data", "Key": "a/b.bin", "Body": b"cipher", "Metadata": {"ct": "x"}},
    )
    stub.add_response(
        "get_object",
        {
            "Body": StreamingBody(io.BytesIO(b"cipher"), 6),
            "ContentLength": 6,
            "LastModified": NOW,
            "Metadata": {"ct": "x"},
        },
        {"Bucket": "jym-data", "Key": "a/b.bin"},
    )
    info = storage.put_object("data", "a/b.bin", b"cipher", {"CT": "x"})
    assert info.size == 6 and info.metadata == {"ct": "x"}
    data, got = storage.get_object("data", "a/b.bin")
    assert data == b"cipher"
    assert got.size == 6 and got.last_modified == NOW and got.metadata == {"ct": "x"}
    stub.assert_no_pending_responses()


def test_s3_errors_mapped(s3: tuple[S3Storage, Stubber]) -> None:
    storage, stub = s3
    stub.add_client_error("get_object", "NoSuchKey", http_status_code=404)
    stub.add_client_error("get_object", "NoSuchBucket", http_status_code=404)
    stub.add_client_error("get_object", "AccessDenied", "secret detail", http_status_code=403)
    with pytest.raises(ObjectNotFound):
        storage.get_object("data", "k")
    with pytest.raises(BucketNotFound):
        storage.get_object("data", "k")
    with pytest.raises(StorageError) as excinfo:
        storage.get_object("data", "k")
    assert not isinstance(excinfo.value, ObjectNotFound | BucketNotFound)
    assert "AccessDenied" in str(excinfo.value)


def test_s3_head_distinguishes_missing_bucket(s3: tuple[S3Storage, Stubber]) -> None:
    storage, stub = s3
    # object missing, bucket exists
    stub.add_client_error("head_object", "404", http_status_code=404)
    stub.add_response("head_bucket", {}, {"Bucket": "jym-data"})
    # bucket missing
    stub.add_client_error("head_object", "404", http_status_code=404)
    stub.add_client_error("head_bucket", "404", http_status_code=404)
    with pytest.raises(ObjectNotFound):
        storage.head_object("data", "k")
    with pytest.raises(BucketNotFound):
        storage.head_object("data", "k")
    stub.assert_no_pending_responses()


def test_s3_head_and_delete(s3: tuple[S3Storage, Stubber]) -> None:
    storage, stub = s3
    head = {"ContentLength": 10, "LastModified": NOW, "Metadata": {"a": "b"}}
    stub.add_response("head_object", head, {"Bucket": "jym-data", "Key": "k"})
    stub.add_response("head_object", head, {"Bucket": "jym-data", "Key": "k"})
    stub.add_response("delete_object", {}, {"Bucket": "jym-data", "Key": "k"})
    info = storage.head_object("data", "k")
    assert info.size == 10 and info.metadata == {"a": "b"}
    storage.delete_object("data", "k")
    stub.assert_no_pending_responses()


def test_s3_delete_missing(s3: tuple[S3Storage, Stubber]) -> None:
    storage, stub = s3
    stub.add_client_error("head_object", "404", http_status_code=404)
    stub.add_response("head_bucket", {}, {"Bucket": "jym-data"})
    with pytest.raises(ObjectNotFound):
        storage.delete_object("data", "k")
    stub.assert_no_pending_responses()  # delete_object never called


def test_s3_list_paginates_and_limits(s3: tuple[S3Storage, Stubber]) -> None:
    storage, stub = s3
    stub.add_response(
        "list_objects_v2",
        {
            "Contents": [
                {"Key": "p/1", "Size": 1, "LastModified": NOW},
                {"Key": "p/2", "Size": 2, "LastModified": NOW},
            ],
            "IsTruncated": True,
            "NextContinuationToken": "tok",
        },
        {"Bucket": "jym-data", "Prefix": "p/", "MaxKeys": 3},
    )
    stub.add_response(
        "list_objects_v2",
        {
            "Contents": [{"Key": "p/3", "Size": 3, "LastModified": NOW}],
            "IsTruncated": True,
            "NextContinuationToken": "tok2",
        },
        {"Bucket": "jym-data", "Prefix": "p/", "MaxKeys": 1, "ContinuationToken": "tok"},
    )
    objs = storage.list_objects("data", prefix="p/", limit=3)
    assert [(o.key, o.size) for o in objs] == [("p/1", 1), ("p/2", 2), ("p/3", 3)]
    assert all(o.bucket == "data" for o in objs)
    stub.assert_no_pending_responses()
    assert storage.list_objects("data", limit=0) == []


def test_s3_list_missing_bucket(s3: tuple[S3Storage, Stubber]) -> None:
    storage, stub = s3
    stub.add_client_error("list_objects_v2", "NoSuchBucket", http_status_code=404)
    with pytest.raises(BucketNotFound):
        storage.list_objects("data")


def test_s3_ensure_bucket(s3: tuple[S3Storage, Stubber]) -> None:
    storage, stub = s3
    stub.add_response("head_bucket", {}, {"Bucket": "jym-data"})
    stub.add_client_error("head_bucket", "404", http_status_code=404)
    stub.add_response("create_bucket", {}, {"Bucket": "jym-new"})
    stub.add_client_error("head_bucket", "404", http_status_code=404)
    stub.add_client_error("create_bucket", "BucketAlreadyOwnedByYou", http_status_code=409)
    storage.ensure_bucket("data")
    storage.ensure_bucket("new")
    storage.ensure_bucket("new")
    stub.assert_no_pending_responses()


def test_s3_ensure_bucket_other_region(s3_client) -> None:
    storage = S3Storage(None, "eu-central-1", None, None, client=s3_client)
    with Stubber(s3_client) as stub:
        stub.add_client_error("head_bucket", "404", http_status_code=404)
        stub.add_response(
            "create_bucket",
            {},
            {
                "Bucket": "data",
                "CreateBucketConfiguration": {"LocationConstraint": "eu-central-1"},
            },
        )
        storage.ensure_bucket("data")
        stub.assert_no_pending_responses()


def test_s3_validation(s3: tuple[S3Storage, Stubber]) -> None:
    storage, _ = s3
    for key in ("../x", "/abs", "a\\b", "a\x00b"):
        with pytest.raises(InvalidName):
            storage.put_object("data", key, b"x")
    with pytest.raises(InvalidName):
        storage.get_object("BAD", "k")
    with pytest.raises(InvalidName):
        storage.put_object("data", "k", b"x", {"bad key": "v"})
    with pytest.raises(InvalidName):
        storage.put_object("data", "k", b"x", {"k": "ş"})
    with pytest.raises(InvalidName):
        storage.ensure_bucket("x" * 60)  # too long with prefix
    with pytest.raises(InvalidName):
        S3Storage(None, "us-east-1", None, None, bucket_prefix="Bad_Prefix", client=object())


def test_s3_healthy(s3: tuple[S3Storage, Stubber]) -> None:
    storage, stub = s3
    stub.add_response("list_buckets", {"Buckets": []})
    stub.add_client_error("list_buckets", "AccessDenied", http_status_code=403)
    assert storage.healthy() is True
    assert storage.healthy() is False


def test_s3_repr_hides_secrets() -> None:
    storage = S3Storage("http://localhost:9000", "us-east-1", "AKIAEXAMPLE", "supersecretvalue")
    assert "supersecretvalue" not in repr(storage)
    assert "AKIAEXAMPLE" not in repr(storage)
    assert storage.name == "s3"


def test_s3_put_any_body(s3: tuple[S3Storage, Stubber]) -> None:
    storage, stub = s3
    stub.add_response(
        "put_object", {}, {"Bucket": "jym-data", "Key": "k", "Body": ANY, "Metadata": {}}
    )
    assert storage.put_object("data", "k", bytearray(b"abc")).size == 3


# ------------------------------------------------------------------------- factory


def test_create_storage_local(tmp_path: Path) -> None:
    settings = Settings(data_dir=tmp_path, storage_backend="local")
    backend = create_storage(settings)
    assert isinstance(backend, LocalStorage)
    assert backend.root == (tmp_path / "objects").resolve()


def test_create_storage_s3(tmp_path: Path) -> None:
    settings = Settings(
        data_dir=tmp_path,
        storage_backend="s3",
        s3_endpoint_url="http://localhost:9000",
        s3_region="us-east-1",
        s3_access_key="minio",
        s3_secret_key="minio-secret",
        s3_bucket_prefix="jym-",
    )
    backend = create_storage(settings)
    assert isinstance(backend, S3Storage)
    creds = backend._client._request_signer._credentials
    assert creds.access_key == "minio" and creds.secret_key == "minio-secret"
    assert backend._client.meta.endpoint_url == "http://localhost:9000"
    assert backend._bucket("data") == "jym-data"


def test_overlong_component_on_read(store: LocalStorage) -> None:
    with pytest.raises(InvalidName):
        store.get_object("data", "a/" + "y" * 256)


def test_local_list_start_after(store: LocalStorage) -> None:
    for k in ("a/1", "a/2", "a/3", "b/1"):
        store.put_object("data", k, b"x")
    assert [o.key for o in store.list_objects("data", prefix="a/", start_after="a/1")] == [
        "a/2", "a/3"]
    assert [o.key for o in store.list_objects("data", start_after="a/3", limit=5)] == ["b/1"]


def test_local_rejects_keys_beyond_path_max(tmp_path: Path) -> None:
    # Regression: a valid 1023-character key of 4-byte characters exceeds PATH_MAX under a
    # long root; the OSError(ENAMETOOLONG) escaped as a 500 and left directories behind.
    s = LocalStorage(tmp_path / ("deep-" * 40))
    bucket = "b" * 63
    s.ensure_bucket(bucket)
    key = "/".join(["\U0001f600" * 63] * 16)
    with pytest.raises(InvalidName):
        s.put_object(bucket, key, b"x")
    with pytest.raises(InvalidName):
        s.head_object(bucket, key)
    assert list((s.root / bucket).iterdir()) == []
