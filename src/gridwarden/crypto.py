"""Envelope encryption for objects at rest (AES-256-GCM).

Every object is encrypted with a fresh, random 256-bit *data encryption key*
(DEK). The DEK itself is encrypted ("wrapped") with the long-lived *master key*.
Only the wrapped DEK is stored next to the ciphertext, so a stolen bucket yields
nothing but authenticated ciphertext, and rotating a master key only requires
re-wrapping DEKs.

Blob format (version 1), all integers big-endian::

    offset  size  field
    0       4     magic            b"GWD\\x00"  (blobs written by v0.1.0: b"JYM\\x00")
    4       1     version          0x01
    5       1     algorithm        0x01 = AES-256-GCM DEK wrapped with AES-256-GCM
    6       12    wrap_nonce       random 96-bit nonce used to wrap the DEK
    18      48    wrapped_dek      AES-GCM(master_key, wrap_nonce, DEK)  (32 B key + 16 B tag)
    66      12    data_nonce       random 96-bit nonce used to encrypt the payload
    78      n+16  ciphertext       AES-GCM(DEK, data_nonce, plaintext)   (payload + 16 B tag)

Authenticated data:

* the DEK wrap uses ``AAD = blob[0:6] || b"dek" || aad``
* the payload uses ``AAD = blob[0:78] || aad``

so the whole header (magic, version, algorithm, nonces and the wrapped key) is
authenticated, and so is the caller-supplied ``aad``. The gateway passes
``f"{bucket}/{key}".encode()`` as ``aad``, which means a blob cannot be moved or
swapped between objects without failing authentication. Because the header has a
fixed length, appending the variable-length ``aad`` after it is unambiguous.

Decryption accepts both magics (:data:`ACCEPTED_MAGICS`); only :data:`MAGIC` is ever
written. The magic is part of the authenticated header, so it cannot be swapped on an
existing blob.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import logging
import math
import os
import secrets
import tempfile
from functools import lru_cache
from pathlib import Path

import numpy as np
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

logger = logging.getLogger(__name__)

MAGIC = b"GWD\x00"
# Magic of blobs written by v0.1.0 (when the project was named JyuneslyMer); still decrypted.
LEGACY_MAGIC = b"JYM\x00"
ACCEPTED_MAGICS = frozenset({MAGIC, LEGACY_MAGIC})
VERSION = 1
ALG_AES256GCM_ENVELOPE = 1

KEY_SIZE = 32
NONCE_SIZE = 12
TAG_SIZE = 16

_PREFIX_LEN = len(MAGIC) + 2  # magic + version + algorithm
_WRAPPED_DEK_LEN = KEY_SIZE + TAG_SIZE
HEADER_LEN = _PREFIX_LEN + NONCE_SIZE + _WRAPPED_DEK_LEN + NONCE_SIZE
MIN_BLOB_LEN = HEADER_LEN + TAG_SIZE

_DEK_LABEL = b"dek"


class DecryptionError(Exception):
    """Raised when a blob is malformed, tampered with, or the key/AAD is wrong.

    The message is deliberately generic so it does not act as an oracle.
    """


def _check_key(key: bytes, what: str = "master key") -> bytes:
    if not isinstance(key, bytes | bytearray | memoryview):
        raise TypeError(f"{what} must be bytes")
    key = bytes(key)
    if len(key) != KEY_SIZE:
        raise ValueError(f"{what} must be exactly {KEY_SIZE} bytes")
    return key


class EnvelopeCipher:
    """AES-256-GCM envelope encryption with a per-object data key."""

    def __init__(self, master_key: bytes) -> None:
        self._master = AESGCM(_check_key(master_key))

    def __repr__(self) -> str:  # never expose key material
        return "EnvelopeCipher(<redacted>)"

    def encrypt(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        """Encrypt ``plaintext`` into a self-describing blob bound to ``aad``.

        ``plaintext`` may be any bytes-like object; it is not copied.
        """
        if not isinstance(plaintext, bytes | bytearray | memoryview):
            plaintext = bytes(plaintext)
        aad = bytes(aad)
        prefix = MAGIC + bytes((VERSION, ALG_AES256GCM_ENVELOPE))

        dek = AESGCM.generate_key(bit_length=KEY_SIZE * 8)
        wrap_nonce = os.urandom(NONCE_SIZE)
        wrapped_dek = self._master.encrypt(wrap_nonce, dek, prefix + _DEK_LABEL + aad)

        data_nonce = os.urandom(NONCE_SIZE)
        header = prefix + wrap_nonce + wrapped_dek + data_nonce
        ciphertext = AESGCM(dek).encrypt(data_nonce, plaintext, header + aad)
        return header + ciphertext

    def decrypt(self, blob: bytes, aad: bytes = b"") -> bytes:
        """Decrypt a blob produced by :meth:`encrypt`.

        Raises :class:`DecryptionError` on any malformed input, tampering,
        wrong master key or wrong ``aad``.
        """
        try:
            blob = bytes(blob)
            aad = bytes(aad)
        except TypeError as exc:
            raise DecryptionError("invalid ciphertext") from exc
        if len(blob) < MIN_BLOB_LEN or blob[: len(MAGIC)] not in ACCEPTED_MAGICS:
            raise DecryptionError("invalid ciphertext")
        version, alg = blob[len(MAGIC)], blob[len(MAGIC) + 1]
        if version != VERSION or alg != ALG_AES256GCM_ENVELOPE:
            raise DecryptionError("unsupported ciphertext version")

        prefix = blob[:_PREFIX_LEN]
        pos = _PREFIX_LEN
        wrap_nonce = blob[pos : pos + NONCE_SIZE]
        pos += NONCE_SIZE
        wrapped_dek = blob[pos : pos + _WRAPPED_DEK_LEN]
        pos += _WRAPPED_DEK_LEN
        data_nonce = blob[pos : pos + NONCE_SIZE]
        header = blob[:HEADER_LEN]
        ciphertext = blob[HEADER_LEN:]

        try:
            dek = self._master.decrypt(wrap_nonce, wrapped_dek, prefix + _DEK_LABEL + aad)
            return AESGCM(dek).decrypt(data_nonce, ciphertext, header + aad)
        except InvalidTag as exc:
            raise DecryptionError("ciphertext authentication failed") from exc


def generate_master_key() -> str:
    """Return a new random master key, url-safe base64 encoded (with padding)."""
    return base64.urlsafe_b64encode(secrets.token_bytes(KEY_SIZE)).decode("ascii")


def decode_master_key(value: str) -> bytes:
    """Decode a url-safe (or standard) base64 master key; ``ValueError`` unless 32 bytes."""
    if not isinstance(value, str):
        raise ValueError("master key must be a base64 string")
    text = "".join(value.split())
    if not text:
        raise ValueError("master key is empty")
    text = text.replace("+", "-").replace("/", "_")
    text += "=" * (-len(text) % 4)
    try:
        raw = base64.b64decode(text.encode("ascii"), altchars=b"-_", validate=True)
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise ValueError("master key is not valid base64") from exc
    if len(raw) != KEY_SIZE:
        raise ValueError(f"master key must decode to exactly {KEY_SIZE} bytes")
    return raw


def _read_key_file(path: Path) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"master key path is not a regular file: {path}")
    mode = path.stat().st_mode & 0o777
    if mode & 0o077:
        logger.warning(
            "master key file %s is accessible by group/others (mode %o); use chmod 600",
            path,
            mode,
        )
    # The file is small; cap the read so a wrong path cannot exhaust memory.
    with path.open("rb") as fh:
        content = fh.read(4096)
    try:
        text = content.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError(f"master key file {path} is not valid base64 text") from exc
    try:
        return decode_master_key(text)
    except ValueError as exc:
        raise ValueError(f"master key file {path} is invalid: {exc}") from exc


def load_or_create_master_key(path: Path) -> bytes:
    """Load the master key from ``path``, creating it (mode 0600) if missing.

    Creation is atomic: the key is written to a private temp file in the same
    directory and then hard-linked into place, so concurrent starters either
    win the race or read the winner's key. An existing file with a wrong length
    or invalid encoding is refused with ``ValueError``; it is never overwritten.
    """
    path = Path(path)
    if path.exists() or path.is_symlink():
        return _read_key_file(path)

    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    encoded = generate_master_key()
    fd, tmp_name = tempfile.mkstemp(prefix=".master-key-", dir=path.parent)
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(encoded.encode("ascii") + b"\n")
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.link(tmp, path)  # atomic, fails if the target already exists
        except FileExistsError:
            return _read_key_file(path)
        except OSError:
            # Filesystem without hard links: fall back to an atomic rename.
            os.replace(tmp, path)
    finally:
        with contextlib.suppress(FileNotFoundError):
            tmp.unlink()
    logger.info("generated new master key at %s", path)
    return decode_master_key(encoded)


_HISTOGRAM_SLICE = 1 << 20  # bytes per np.bincount call (bounds the int64 temporary)
# Below this length the size correction would mostly amplify noise; the plain plug-in
# estimate is returned instead.
MIN_CORRECTED_ENTROPY_LEN = 128
_EXACT_EXPECTATION_MAX = 1 << 16


def byte_histogram(data: bytes | bytearray | memoryview) -> np.ndarray:
    """Counts of each byte value (``int64[256]``) without widening the whole input.

    ``np.bincount`` converts its input to ``intp``; on a 100 MiB payload that is an 800 MiB
    temporary. Counting fixed-size slices keeps the temporary at 8 MiB.
    """
    arr = np.frombuffer(data, dtype=np.uint8)
    counts = np.zeros(256, dtype=np.int64)
    for start in range(0, arr.size, _HISTOGRAM_SLICE):
        counts += np.bincount(arr[start : start + _HISTOGRAM_SLICE], minlength=256)
    return counts


@lru_cache(maxsize=8192)
def expected_uniform_entropy(n: int) -> float:
    """Expected plug-in Shannon entropy (bits/byte) of ``n`` uniformly random bytes.

    The plug-in estimator is biased low for short inputs: 400 random bytes measure about
    7.49 bits/byte, not 8. Exact for ``n <= 65536`` (byte counts are Binomial(n, 1/256)),
    second-order asymptotic beyond (the bias is then below 0.003 bits/byte).
    """
    if n <= 1:
        return 0.0
    if n > _EXACT_EXPECTATION_MAX:
        return 8.0 - 255.0 / (2.0 * n * math.log(2))
    p = 1.0 / 256.0
    mean = n * p
    hi = min(n, int(mean + 12.0 * math.sqrt(mean) + 24))
    ks = np.arange(1, hi + 1, dtype=np.float64)
    log_pmf = (
        math.lgamma(n + 1)
        - np.array([math.lgamma(k + 1) + math.lgamma(n - k + 1) for k in range(1, hi + 1)])
        + ks * math.log(p)
        + (n - ks) * math.log1p(-p)
    )
    q = ks / n
    return float(256.0 * np.sum(np.exp(log_pmf) * -(q * np.log2(q))))


def entropy_from_histogram(counts: np.ndarray, *, size_corrected: bool = True) -> float:
    """Entropy in bits/byte (0.0 .. 8.0) from a 256-bin byte histogram."""
    total = int(counts.sum())
    if total <= 0:
        return 0.0
    nz = counts[counts > 0].astype(np.float64)
    probs = nz / float(total)
    entropy = float(-(probs * np.log2(probs)).sum())
    if not math.isfinite(entropy):
        return 0.0
    if size_corrected and total >= MIN_CORRECTED_ENTROPY_LEN:
        # Scale by the estimator's expected value on random data of the same length, so
        # ciphertext measures ~8.0 bits/byte at any size (training data assumes that).
        entropy *= 8.0 / expected_uniform_entropy(total)
    return min(8.0, max(0.0, entropy))


def shannon_entropy(
    data: bytes | bytearray | memoryview, *, size_corrected: bool = True
) -> float:
    """Shannon entropy of ``data`` in bits per byte (0.0 .. 8.0); 0.0 for empty input.

    By default the estimate is *size-corrected* (see :func:`entropy_from_histogram`):
    encrypted or random data measures close to 8.0 whether it is 400 bytes or 40 MB,
    which is what the detection models were trained on. ``size_corrected=False`` returns
    the plain plug-in estimate. Memory use is bounded (see :func:`byte_histogram`).
    """
    if not data:
        return 0.0
    return entropy_from_histogram(byte_histogram(data), size_corrected=size_corrected)
