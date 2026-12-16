from __future__ import annotations

import base64
import os
import stat
from pathlib import Path

import pytest

from jyuneslymer.crypto import (
    HEADER_LEN,
    MAGIC,
    DecryptionError,
    EnvelopeCipher,
    decode_master_key,
    generate_master_key,
    load_or_create_master_key,
    shannon_entropy,
)

AAD = b"bucket/key.txt"


@pytest.fixture
def key() -> bytes:
    return os.urandom(32)


@pytest.fixture
def cipher(key: bytes) -> EnvelopeCipher:
    return EnvelopeCipher(key)


@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 4096, 1_000_003])
def test_round_trip(cipher: EnvelopeCipher, size: int) -> None:
    data = os.urandom(size)
    blob = cipher.encrypt(data, AAD)
    assert blob.startswith(MAGIC)
    assert len(blob) == HEADER_LEN + size + 16
    assert cipher.decrypt(blob, AAD) == data


def test_round_trip_default_aad(cipher: EnvelopeCipher) -> None:
    assert cipher.decrypt(cipher.encrypt(b"hello")) == b"hello"


def test_encryption_is_randomised(cipher: EnvelopeCipher) -> None:
    a = cipher.encrypt(b"same plaintext", AAD)
    b = cipher.encrypt(b"same plaintext", AAD)
    assert a != b
    assert b"same plaintext" not in a


def test_every_byte_flip_is_detected(cipher: EnvelopeCipher) -> None:
    blob = cipher.encrypt(b"secret payload", AAD)
    for i in range(len(blob)):
        tampered = bytearray(blob)
        tampered[i] ^= 0x01
        with pytest.raises(DecryptionError):
            cipher.decrypt(bytes(tampered), AAD)


def test_truncation_and_extension_detected(cipher: EnvelopeCipher) -> None:
    blob = cipher.encrypt(b"secret payload", AAD)
    for bad in (blob[:-1], blob + b"\x00", blob[:HEADER_LEN], b"", b"garbage"):
        with pytest.raises(DecryptionError):
            cipher.decrypt(bad, AAD)


def test_wrong_aad_rejected(cipher: EnvelopeCipher) -> None:
    blob = cipher.encrypt(b"payload", b"bucket-a/x")
    with pytest.raises(DecryptionError):
        cipher.decrypt(blob, b"bucket-b/x")
    with pytest.raises(DecryptionError):
        cipher.decrypt(blob)


def test_wrong_key_rejected(cipher: EnvelopeCipher) -> None:
    blob = cipher.encrypt(b"payload", AAD)
    with pytest.raises(DecryptionError):
        EnvelopeCipher(os.urandom(32)).decrypt(blob, AAD)


def test_unsupported_version_rejected(cipher: EnvelopeCipher) -> None:
    blob = bytearray(cipher.encrypt(b"payload", AAD))
    blob[len(MAGIC)] = 99
    with pytest.raises(DecryptionError):
        cipher.decrypt(bytes(blob), AAD)


@pytest.mark.parametrize("bad", [b"", b"x" * 16, b"x" * 31, b"x" * 33])
def test_master_key_length_enforced(bad: bytes) -> None:
    with pytest.raises(ValueError):
        EnvelopeCipher(bad)


def test_repr_hides_key(key: bytes) -> None:
    assert key.hex() not in repr(EnvelopeCipher(key))


def test_generate_and_decode_master_key() -> None:
    encoded = generate_master_key()
    raw = decode_master_key(encoded)
    assert len(raw) == 32
    assert base64.urlsafe_b64encode(raw).decode() == encoded
    assert generate_master_key() != encoded
    # unpadded and surrounding whitespace are tolerated
    assert decode_master_key("  " + encoded.rstrip("=") + "\n") == raw


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "not base64 !!!",
        base64.urlsafe_b64encode(b"x" * 16).decode(),
        base64.urlsafe_b64encode(b"x" * 33).decode(),
        "é" * 44,
    ],
)
def test_decode_master_key_rejects(bad: str) -> None:
    with pytest.raises(ValueError):
        decode_master_key(bad)


def test_load_or_create_master_key(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "dir" / "master.key"
    key = load_or_create_master_key(path)
    assert len(key) == 32
    assert path.is_file()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert load_or_create_master_key(path) == key
    # no temp files left behind
    assert [p.name for p in path.parent.iterdir()] == ["master.key"]
    # usable with the cipher
    assert EnvelopeCipher(key).decrypt(EnvelopeCipher(key).encrypt(b"x")) == b"x"


def test_load_master_key_refuses_wrong_length(tmp_path: Path) -> None:
    path = tmp_path / "master.key"
    path.write_text(base64.urlsafe_b64encode(b"k" * 16).decode())
    with pytest.raises(ValueError):
        load_or_create_master_key(path)
    # never overwritten
    assert path.read_text() == base64.urlsafe_b64encode(b"k" * 16).decode()


def test_load_master_key_refuses_garbage_and_directories(tmp_path: Path) -> None:
    path = tmp_path / "master.key"
    path.write_bytes(b"\xff\xfe binary")
    with pytest.raises(ValueError):
        load_or_create_master_key(path)
    with pytest.raises(ValueError):
        load_or_create_master_key(tmp_path)


def test_load_master_key_refuses_symlink(tmp_path: Path) -> None:
    real = tmp_path / "real.key"
    real.write_text(generate_master_key())
    link = tmp_path / "master.key"
    link.symlink_to(real)
    with pytest.raises(ValueError):
        load_or_create_master_key(link)


def test_load_existing_master_key(tmp_path: Path) -> None:
    encoded = generate_master_key()
    path = tmp_path / "master.key"
    path.write_text(encoded + "\n")
    path.chmod(0o600)
    assert load_or_create_master_key(path) == decode_master_key(encoded)


def test_entropy() -> None:
    assert shannon_entropy(b"") == 0.0
    assert shannon_entropy(b"\x00" * 4096) == pytest.approx(0.0, abs=1e-9)
    assert shannon_entropy(b"ab" * 100) == pytest.approx(1.0)
    assert shannon_entropy(bytes(range(256)) * 4) == pytest.approx(8.0)
    assert shannon_entropy(os.urandom(65536)) > 7.9
    text = b"The quick brown fox jumps over the lazy dog. " * 50
    assert 3.0 < shannon_entropy(text) < 5.0
    assert 0.0 <= shannon_entropy(bytearray(b"xyz")) <= 8.0


def test_ciphertext_has_high_entropy(cipher: EnvelopeCipher) -> None:
    blob = cipher.encrypt(b"\x00" * 65536, AAD)
    assert shannon_entropy(blob) > 7.9


def test_concurrent_master_key_creation_agrees(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor

    path = tmp_path / "keys" / "master.key"
    with ThreadPoolExecutor(max_workers=8) as pool:
        keys = list(pool.map(lambda _: load_or_create_master_key(path), range(16)))
    assert len(set(keys)) == 1
    assert load_or_create_master_key(path) == keys[0]
