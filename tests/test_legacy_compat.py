"""Data and credentials written by v0.1.0 (released as JyuneslyMer) keep working after the
rename to GridWarden: API keys, the database file, encrypted blobs, object metadata, the
local storage layout and trained model bundles."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import shutil
import warnings
from pathlib import Path
from typing import Any

import pytest

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    from fastapi.testclient import TestClient

from gridwarden.api import create_app
from gridwarden.api.gateway import (
    LEGACY_META_FORMAT,
    LEGACY_META_PLAINTEXT_SIZE,
    META_FORMAT,
    META_PLAINTEXT_SIZE,
    object_aad,
    stored_metadata,
)
from gridwarden.config import Settings
from gridwarden.crypto import (
    LEGACY_MAGIC,
    MAGIC,
    MIN_BLOB_LEN,
    DecryptionError,
    EnvelopeCipher,
)
from gridwarden.detection.engine import LEGACY_MANIFEST_FORMAT, MANIFEST_FILE, load_bundle
from gridwarden.persistence import (
    KEY_PREFIX,
    LEGACY_KEY_PREFIX,
    Database,
    migrate_legacy_database,
)
from gridwarden.storage.local import (
    LEGACY_META_DIR,
    LEGACY_TMP_DIR,
    META_DIR,
    TMP_DIR,
    LocalStorage,
)

pytestmark = pytest.mark.filterwarnings("ignore::DeprecationWarning")

# A blob produced by the v0.1.0 code (``EnvelopeCipher(bytes(range(32))).encrypt(...)``)
# with the old magic b"JYM\x00", bound to the object path "legacy/reports/q1.txt".
V010_MASTER_KEY = bytes(range(32))
V010_PLAINTEXT = b"object written by v0.1.0\n"
V010_BUCKET, V010_KEY = "legacy", "reports/q1.txt"
V010_BLOB = bytes.fromhex(
    "4a594d000101677e41326d2775ffd3c826fc37d7e5e1f95032d23d3853c09785ffde644cecd9d75d"
    "312e3cfa6d126dbee22ea98a315f53239a729b84b957b3361ac7ad11e41d5cdede8e3bc297e4b388"
    "0f69540df5c816953c0fe5c3d770e5072a9d8b2f685da1c157f813e767abca0b5eed728eaef954"
)
ADMIN_TOKEN = "legacy-admin-token-0123456789"


# ------------------------------------------------------------------------------ crypto
def test_magic_values() -> None:
    assert MAGIC == b"GWD\x00"
    assert LEGACY_MAGIC == b"JYM\x00"
    assert len(MAGIC) == len(LEGACY_MAGIC)


def test_new_blobs_use_the_gridwarden_magic() -> None:
    cipher = EnvelopeCipher(V010_MASTER_KEY)
    blob = cipher.encrypt(b"fresh", aad=b"b/k")
    assert blob[:4] == MAGIC
    assert len(blob) == MIN_BLOB_LEN + len(b"fresh")
    assert cipher.decrypt(blob, aad=b"b/k") == b"fresh"


def test_v010_blob_still_decrypts() -> None:
    assert V010_BLOB[:4] == LEGACY_MAGIC
    cipher = EnvelopeCipher(V010_MASTER_KEY)
    aad = object_aad(V010_BUCKET, V010_KEY)
    assert cipher.decrypt(V010_BLOB, aad=aad) == V010_PLAINTEXT
    # Still bound to its path and key.
    with pytest.raises(DecryptionError):
        cipher.decrypt(V010_BLOB, aad=b"legacy/other.txt")
    with pytest.raises(DecryptionError):
        EnvelopeCipher(bytes(32)).decrypt(V010_BLOB, aad=aad)


def test_magic_cannot_be_swapped_on_an_existing_blob() -> None:
    """The magic is authenticated: relabelling a blob in either direction fails."""
    cipher = EnvelopeCipher(V010_MASTER_KEY)
    aad = object_aad(V010_BUCKET, V010_KEY)
    with pytest.raises(DecryptionError):
        cipher.decrypt(MAGIC + V010_BLOB[4:], aad=aad)
    new_blob = cipher.encrypt(V010_PLAINTEXT, aad=aad)
    with pytest.raises(DecryptionError):
        cipher.decrypt(LEGACY_MAGIC + new_blob[4:], aad=aad)
    with pytest.raises(DecryptionError, match="invalid ciphertext"):
        cipher.decrypt(b"XXX\x00" + new_blob[4:], aad=aad)


# ------------------------------------------------------------------------------ API keys
def test_new_keys_use_the_gw_prefix_and_legacy_keys_still_verify() -> None:
    assert KEY_PREFIX == "gw_"
    assert LEGACY_KEY_PREFIX == "jym_"
    with Database(":memory:") as db:
        record, key = db.create_api_key("svc")
        assert key.startswith(f"gw_{record.key_id}_")
        legacy = LEGACY_KEY_PREFIX + key.removeprefix(KEY_PREFIX)
        assert Database.parse_key_id(legacy) == record.key_id
        verified = db.verify_api_key(legacy)
        assert verified is not None and verified.key_id == record.key_id
        assert db.verify_api_key(key) is not None
        # The secret is still checked for legacy keys.
        assert db.verify_api_key(legacy[:-1] + ("A" if legacy[-1] != "A" else "B")) is None
        for bad in ("jy_" + key[3:], "JYM_" + key[3:], "GW_" + key[3:], "gwjym_" + key[3:],
                    "x" + legacy, legacy + "\n"):
            assert db.verify_api_key(bad) is None


# ------------------------------------------------------------------------------ database file
def test_database_paths(tmp_path: Path) -> None:
    settings = Settings(data_dir=tmp_path)
    assert settings.database_path == tmp_path / "gridwarden.db"
    assert settings.legacy_database_path == tmp_path / "jyuneslymer.db"


def test_legacy_database_is_renamed_with_wal_and_shm(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Un-checkpointed WAL content survives the rename (it moves with the database)."""
    live, snapshot = tmp_path / "live", tmp_path / "snapshot"
    snapshot.mkdir()
    db = Database(live / "jyuneslymer.db")
    try:
        db._conn.execute("PRAGMA wal_autocheckpoint = 0")
        record, key = db.create_api_key("legacy-svc")
        names = ["jyuneslymer.db", "jyuneslymer.db-wal", "jyuneslymer.db-shm"]
        assert (live / "jyuneslymer.db-wal").stat().st_size > 0
        for name in names:  # what is on disk if the v0.1.0 process died right now
            shutil.copy2(live / name, snapshot / name)
    finally:
        db.close()

    legacy, new = snapshot / "jyuneslymer.db", snapshot / "gridwarden.db"
    with caplog.at_level(logging.INFO, logger="gridwarden.persistence"):
        assert migrate_legacy_database(legacy, new) is True
    assert "renamed legacy database" in caplog.text
    assert sorted(p.name for p in snapshot.iterdir()) == [
        "gridwarden.db", "gridwarden.db-shm", "gridwarden.db-wal"
    ]
    with Database(new) as migrated:
        verified = migrated.verify_api_key(LEGACY_KEY_PREFIX + key.removeprefix(KEY_PREFIX))
        assert verified is not None and verified.key_id == record.key_id


def test_legacy_database_rename_without_sidecars(tmp_path: Path) -> None:
    with Database(tmp_path / "jyuneslymer.db") as db:
        db.create_api_key("svc")
    assert not (tmp_path / "jyuneslymer.db-wal").exists()  # checkpointed on close
    assert migrate_legacy_database(tmp_path / "jyuneslymer.db", tmp_path / "gridwarden.db")
    assert [p.name for p in tmp_path.iterdir()] == ["gridwarden.db"]
    with Database(tmp_path / "gridwarden.db") as db:
        assert len(db.list_api_keys()) == 1


def test_legacy_database_rename_is_a_noop_when_not_applicable(tmp_path: Path) -> None:
    legacy, new = tmp_path / "jyuneslymer.db", tmp_path / "gridwarden.db"
    assert migrate_legacy_database(legacy, new) is False  # nothing there
    legacy.write_bytes(b"old")
    new.write_bytes(b"new")
    assert migrate_legacy_database(legacy, new) is False  # never overwrite the new file
    assert legacy.read_bytes() == b"old" and new.read_bytes() == b"new"
    new.unlink()
    legacy.unlink()
    legacy.mkdir()  # not a regular file
    assert migrate_legacy_database(legacy, new) is False
    assert not new.exists()


# ------------------------------------------------------------------------------ metadata
def test_stored_metadata_maps_legacy_names() -> None:
    assert META_PLAINTEXT_SIZE == "gw-plaintext-size" and META_FORMAT == "gw-format"
    legacy = {LEGACY_META_PLAINTEXT_SIZE: "25", LEGACY_META_FORMAT: "envelope-v1", "x": "y"}
    assert stored_metadata(legacy) == {
        META_PLAINTEXT_SIZE: "25", META_FORMAT: "envelope-v1", "x": "y"
    }
    current = {META_PLAINTEXT_SIZE: "3", LEGACY_META_PLAINTEXT_SIZE: "25"}
    assert stored_metadata(current) == {META_PLAINTEXT_SIZE: "3"}  # current names win
    assert stored_metadata({}) == {}


# ------------------------------------------------------------------------------ local storage
def _write_v010_object(root: Path, bucket: str, key: str, data: bytes,
                       metadata: dict[str, str]) -> Path:
    """Lay out an object exactly as the v0.1.0 LocalStorage did."""
    (root / bucket / key).parent.mkdir(parents=True, exist_ok=True)
    (root / bucket / key).write_bytes(data)
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
    sidecar = root / LEGACY_META_DIR / bucket / f"{digest}.json"
    sidecar.parent.mkdir(parents=True, exist_ok=True)
    sidecar.write_text(json.dumps({"key": key, "metadata": metadata}))
    (root / LEGACY_TMP_DIR).mkdir(exist_ok=True)
    return sidecar


V010_METADATA = {LEGACY_META_PLAINTEXT_SIZE: "25", LEGACY_META_FORMAT: "envelope-v1"}


def test_local_storage_directory_names() -> None:
    assert (META_DIR, TMP_DIR) == (".gw-meta", ".gw-tmp")
    assert (LEGACY_META_DIR, LEGACY_TMP_DIR) == (".jym-meta", ".jym-tmp")


def test_local_storage_reads_lists_and_deletes_v010_objects(tmp_path: Path) -> None:
    root = tmp_path / "objects"
    sidecar = _write_v010_object(root, "legacy", "a/one.bin", b"blob-1", V010_METADATA)
    _write_v010_object(root, "legacy", "two.bin", b"blob-2", {"jym-format": "envelope-v1"})
    storage = LocalStorage(root)
    assert not (root / LEGACY_TMP_DIR).exists()  # empty legacy staging dir is dropped
    assert (root / META_DIR).is_dir() and (root / TMP_DIR).is_dir()

    data, info = storage.get_object("legacy", "a/one.bin")
    assert data == b"blob-1" and info.metadata == V010_METADATA
    assert storage.head_object("legacy", "a/one.bin").metadata == V010_METADATA
    listing = storage.list_objects("legacy")
    assert [i.key for i in listing] == ["a/one.bin", "two.bin"]
    assert listing[0].metadata == V010_METADATA

    storage.delete_object("legacy", "a/one.bin")
    assert not sidecar.exists()
    assert [i.key for i in storage.list_objects("legacy")] == ["two.bin"]


def test_local_storage_overwrite_replaces_legacy_sidecar(tmp_path: Path) -> None:
    root = tmp_path / "objects"
    s1 = _write_v010_object(root, "legacy", "with-meta.bin", b"old", V010_METADATA)
    s2 = _write_v010_object(root, "legacy", "no-meta.bin", b"old", V010_METADATA)
    storage = LocalStorage(root)

    storage.put_object("legacy", "with-meta.bin", b"new", {META_FORMAT: "envelope-v1"})
    assert not s1.exists()
    new_sidecar = root / META_DIR / "legacy" / s1.name
    assert json.loads(new_sidecar.read_text())["metadata"] == {META_FORMAT: "envelope-v1"}
    assert storage.head_object("legacy", "with-meta.bin").metadata == {META_FORMAT: "envelope-v1"}

    # Overwriting without metadata must not let the stale legacy sidecar resurface.
    storage.put_object("legacy", "no-meta.bin", b"new")
    assert not s2.exists()
    assert storage.head_object("legacy", "no-meta.bin").metadata == {}


def test_local_storage_keeps_non_empty_legacy_tmp_dir(tmp_path: Path) -> None:
    root = tmp_path / "objects"
    (root / LEGACY_TMP_DIR).mkdir(parents=True)
    (root / LEGACY_TMP_DIR / "obj-leftover").write_bytes(b"x")
    LocalStorage(root)
    assert (root / LEGACY_TMP_DIR / "obj-leftover").exists()  # never deletes data


# ------------------------------------------------------------------------------ model bundle
@pytest.fixture(scope="module")
def tiny_models(tmp_path_factory: pytest.TempPathFactory) -> Path:
    import numpy as np

    from gridwarden.detection.anomaly import AnomalyDetector
    from gridwarden.detection.classifier import AttackClassifier
    from gridwarden.detection.engine import save_bundle
    from gridwarden.features import build_matrix
    from gridwarden.models import AttackType
    from gridwarden.simulator import generate_dataset

    events = generate_dataset(seed=5, hours=4.0, n_users=12, attacks_per_type=2)
    X, y = build_matrix(events)
    benign = X[np.array([lbl is AttackType.NORMAL for lbl in y])]
    anomaly = AnomalyDetector(n_estimators=20, ae_max_iter=10, random_state=1).fit(benign)
    clf = AttackClassifier(max_iter=20, random_state=1).fit(X, y)
    out = tmp_path_factory.mktemp("tiny-models")
    save_bundle(out, anomaly, clf, benign.mean(axis=0), benign.std(axis=0))
    return out


def test_legacy_manifest_format_is_accepted(tiny_models: Path, tmp_path: Path) -> None:
    models = tmp_path / "models"
    shutil.copytree(tiny_models, models)
    manifest = json.loads((models / MANIFEST_FILE).read_text())
    assert manifest["format"] == "gridwarden-models"
    assert load_bundle(models) is not None
    manifest["format"] = LEGACY_MANIFEST_FORMAT
    (models / MANIFEST_FILE).write_text(json.dumps(manifest))
    assert load_bundle(models) is not None


# ------------------------------------------------------------------------------ end to end
def _v010_data_dir(data_dir: Path) -> tuple[str, Path]:
    """A data directory as left behind by a v0.1.0 gateway; returns (api key, sidecar)."""
    data_dir.mkdir(mode=0o700)
    with Database(data_dir / "jyuneslymer.db") as db:
        _, key = db.create_api_key("legacy-client")
    legacy_key = LEGACY_KEY_PREFIX + key.removeprefix(KEY_PREFIX)
    sidecar = _write_v010_object(
        data_dir / "objects", V010_BUCKET, V010_KEY, V010_BLOB,
        {LEGACY_META_PLAINTEXT_SIZE: str(len(V010_PLAINTEXT)), LEGACY_META_FORMAT: "envelope-v1"},
    )
    return legacy_key, sidecar


def test_v010_data_directory_keeps_working(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    data_dir = tmp_path / "data"
    legacy_key, sidecar = _v010_data_dir(data_dir)
    values: dict[str, Any] = {
        "data_dir": data_dir,
        "auto_train": False,
        "admin_token": ADMIN_TOKEN,
        "trust_proxy_headers": True,
        "webhook_url": None,
        "master_key": base64.urlsafe_b64encode(V010_MASTER_KEY).decode(),
        "allowed_origins": [],
        "model_dir": None,
        "local_storage_root": None,
        "storage_backend": "local",
    }
    headers = {"X-API-Key": legacy_key, "X-Forwarded-For": "198.51.100.10",
               "X-Geo-Country": "TR", "User-Agent": "legacy-client/0.1"}
    path = f"/v1/buckets/{V010_BUCKET}/objects/{V010_KEY}"
    with caplog.at_level(logging.INFO, logger="gridwarden.persistence"), \
            TestClient(create_app(Settings(**values))) as client:
        assert "renamed legacy database" in caplog.text
        assert (data_dir / "gridwarden.db").is_file()
        assert not (data_dir / "jyuneslymer.db").exists()

        resp = client.get(path, headers=headers)
        assert resp.status_code == 200, resp.text
        assert resp.content == V010_PLAINTEXT

        listing = client.get(f"/v1/buckets/{V010_BUCKET}/objects", headers=headers)
        assert listing.status_code == 200
        assert [(o["key"], o["size"]) for o in listing.json()["objects"]] == [
            (V010_KEY, len(V010_PLAINTEXT))
        ]

        # New writes use the new magic and metadata names next to the legacy object.
        assert client.put(f"/v1/buckets/{V010_BUCKET}/objects/new.txt", content=b"hello",
                          headers=headers).status_code == 201
        root = data_dir / "objects"
        assert (root / V010_BUCKET / "new.txt").read_bytes()[:4] == MAGIC
        digest = hashlib.sha256(b"new.txt").hexdigest()
        doc = json.loads((root / META_DIR / V010_BUCKET / f"{digest}.json").read_text())
        assert set(doc["metadata"]) == {META_PLAINTEXT_SIZE, META_FORMAT}

        assert client.delete(path, headers=headers).status_code == 204
        assert not (root / V010_BUCKET / V010_KEY).exists()
        assert not sidecar.exists()

        created = client.post("/admin/keys", json={"name": "new"},
                              headers={"X-Admin-Token": ADMIN_TOKEN})
        assert created.status_code == 201
        assert created.json()["api_key"].startswith("gw_")
