"""
NSS-EC core pipeline.

Layers, in order:
  1. Reed-Solomon erasure coding, zfec RS(9,6): any 6 of 9 shards rebuild the file
  2. AES-256-GCM per shard, key = HKDF-SHA256(master_key, "nss-ec-shard-<i>")
  3. Shamir secret sharing (k=2, n=3) of the master key over GF(2^521 - 1)
  4. Full-rotation key placement: CSP i stores shards of CSP i and the AES keys
     for the shards of CSP (i+1) % 3, so no provider can decrypt what it stores.

File integrity is checked with a keyed MAC (HMAC-SHA256 under a key derived
from the master key). Earlier versions stored the plaintext SHA-256 next to
every Shamir share, which let any single provider confirm a guessed file
("confirmation-of-file" leak). The MAC can only be checked after the master
key is rebuilt, so one provider learns nothing from it. See CHANGELOG.md.

Author: Noah Kimaru | Kyoto Institute of Technology | 2026
"""

from __future__ import annotations

import hashlib
import hmac
import multiprocessing
import os
import secrets
import time
import tracemalloc
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Optional

import zfec
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# ---------------------------------------------------------------------------
# Constants (the thesis configuration; tests import these, never hard-code)
# ---------------------------------------------------------------------------
RS_K = 6                       # data shards needed to rebuild
RS_M = 3                       # parity shards
RS_N = RS_K + RS_M             # 9 shards in total
NUM_CSP = 3                    # providers
SHARDS_PER_CSP = RS_N // NUM_CSP

SHAMIR_K = 2                   # shares needed for the master key
SHAMIR_N = 3                   # one share per provider
SHAMIR_PRIME = (1 << 521) - 1  # Mersenne prime M521

AES_KEY_LEN = 32
NONCE_LEN = 12
TAG_LEN = 16

_WORKERS = min(RS_N, multiprocessing.cpu_count())


# ---------------------------------------------------------------------------
# Placement rule
# ---------------------------------------------------------------------------
def shards_of(csp_idx: int) -> list[int]:
    """Shard indices stored at provider csp_idx."""
    return list(range(csp_idx * SHARDS_PER_CSP, (csp_idx + 1) * SHARDS_PER_CSP))


def csp_of_shard(shard_idx: int) -> int:
    """Provider that stores shard_idx."""
    return shard_idx // SHARDS_PER_CSP


def key_bundle_target(csp_idx: int) -> int:
    """Provider whose shard keys are stored at csp_idx (full rotation: i+1)."""
    return (csp_idx + 1) % NUM_CSP


def key_owner(shard_idx: int) -> int:
    """Provider that holds the AES key for shard_idx (full rotation: i-1)."""
    return (csp_of_shard(shard_idx) - 1) % NUM_CSP


# ---------------------------------------------------------------------------
# Shamir secret sharing over GF(2^521 - 1)
# ---------------------------------------------------------------------------
def _shamir_split(secret_int: int, k: int, n: int, prime: int) -> list[tuple[int, int]]:
    coeffs = [secret_int] + [secrets.randbelow(prime) for _ in range(k - 1)]
    return [(x, sum(c * pow(x, i, prime) for i, c in enumerate(coeffs)) % prime)
            for x in range(1, n + 1)]


def _shamir_reconstruct(shares: list[tuple[int, int]], prime: int) -> int:
    secret = 0
    for i, (xi, yi) in enumerate(shares):
        num = den = 1
        for j, (xj, _) in enumerate(shares):
            if i != j:
                num = (num * (-xj)) % prime
                den = (den * (xi - xj)) % prime
        secret = (secret + yi * num * pow(den, prime - 2, prime)) % prime
    return secret


def shamir_split_key(master_key: bytes) -> list[tuple[int, int]]:
    return _shamir_split(int.from_bytes(master_key, "big"), SHAMIR_K, SHAMIR_N, SHAMIR_PRIME)


def shamir_reconstruct_key(shares: list[tuple[int, int]]) -> bytes:
    """
    Lagrange interpolation at x=0. With fewer than SHAMIR_K shares the result
    is an unrelated field element; it is reduced to 256 bits so that callers
    (T02, T06) can try it as an AES key and observe InvalidTag.
    """
    secret_int = _shamir_reconstruct(list(shares), SHAMIR_PRIME)
    return (secret_int % (1 << (AES_KEY_LEN * 8))).to_bytes(AES_KEY_LEN, "big")


# ---------------------------------------------------------------------------
# Key derivation and file MAC
# ---------------------------------------------------------------------------
def _hkdf(master_key: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=AES_KEY_LEN, salt=None,
                info=info).derive(master_key)


def derive_shard_key(master_key: bytes, shard_index: int) -> bytes:
    return _hkdf(master_key, f"nss-ec-shard-{shard_index}".encode())


def file_mac(master_key: bytes, data: bytes) -> str:
    """HMAC-SHA256 of the plaintext under a key derived from the master key."""
    return hmac.new(_hkdf(master_key, b"nss-ec-file-mac"), data, hashlib.sha256).hexdigest()


class IntegrityError(ValueError):
    """Rebuilt plaintext does not match the stored file MAC."""


# ---------------------------------------------------------------------------
# Reed-Solomon
# ---------------------------------------------------------------------------
def rs_encode(data: bytes) -> tuple[list[bytes], int]:
    """Encode into RS_N shards. Returns (shards, padding)."""
    padding = (RS_K - len(data) % RS_K) % RS_K
    padded = data + b"\x00" * padding
    chunk = len(padded) // RS_K
    shards = zfec.Encoder(RS_K, RS_N).encode([padded[i * chunk:(i + 1) * chunk] for i in range(RS_K)])
    return list(shards), padding


def rs_decode(shards: list[bytes], indices: list[int], padding: int) -> bytes:
    """Decode from exactly RS_K shards. Raises ValueError below the threshold."""
    if len(shards) < RS_K or len(set(indices)) < RS_K:
        raise ValueError(f"RS threshold not met: {len(set(indices))} of {RS_K} shards")
    blocks = zfec.Decoder(RS_K, RS_N).decode(list(shards[:RS_K]), list(indices[:RS_K]))
    data = b"".join(blocks)
    return data[:-padding] if padding else data


# ---------------------------------------------------------------------------
# AES-256-GCM
# ---------------------------------------------------------------------------
def encrypt_shard(shard: bytes, master_key: bytes, shard_index: int) -> tuple[bytes, bytes]:
    nonce = os.urandom(NONCE_LEN)
    return nonce, AESGCM(derive_shard_key(master_key, shard_index)).encrypt(nonce, shard, None)


def decrypt_shard(nonce: bytes, ciphertext: bytes, master_key: bytes, shard_index: int) -> bytes:
    """Raises cryptography.exceptions.InvalidTag on a wrong key or tampering."""
    return AESGCM(derive_shard_key(master_key, shard_index)).decrypt(nonce, ciphertext, None)


# ---------------------------------------------------------------------------
# High-level encode / decode
# ---------------------------------------------------------------------------
@dataclass
class EncodeResult:
    master_key: bytes
    shamir_shares: list[tuple[int, int]]
    shard_nonces: list[bytes]
    shards: list[bytes]                 # encrypted shards (ciphertext || tag)
    padding: int
    file_mac: str                       # HMAC-SHA256, safe to store at providers
    file_sha256: str                    # plaintext hash, client-side only, never uploaded
    size_bytes: int
    version: int = 1
    timings: dict = field(default_factory=dict)
    memory_peak_mb: float = 0.0


def encode(data: bytes, profile: bool = False, version: int = 1,
           master_key: Optional[bytes] = None) -> EncodeResult:
    timings: dict = {}
    if profile:
        tracemalloc.start()
    t0 = time.perf_counter()

    master_key = master_key or secrets.token_bytes(AES_KEY_LEN)

    t = time.perf_counter()
    raw_shards, padding = rs_encode(data)
    timings["rs_encode_ms"] = (time.perf_counter() - t) * 1000

    t = time.perf_counter()
    nonces: list = [None] * RS_N
    enc: list = [None] * RS_N
    # OpenSSL releases the GIL for AES-GCM, so threads give real parallelism.
    with ThreadPoolExecutor(max_workers=_WORKERS) as ex:
        for i, (n, ct) in enumerate(ex.map(lambda a: encrypt_shard(a[1], master_key, a[0]),
                                           enumerate(raw_shards))):
            nonces[i], enc[i] = n, ct
    timings["aes_encrypt_ms"] = (time.perf_counter() - t) * 1000

    t = time.perf_counter()
    shares = shamir_split_key(master_key)
    timings["shamir_split_ms"] = (time.perf_counter() - t) * 1000

    t = time.perf_counter()
    mac = file_mac(master_key, data)
    sha = hashlib.sha256(data).hexdigest()
    timings["mac_ms"] = (time.perf_counter() - t) * 1000
    timings["total_encode_ms"] = (time.perf_counter() - t0) * 1000

    peak = 0.0
    if profile:
        peak = tracemalloc.get_traced_memory()[1] / 1024 / 1024
        tracemalloc.stop()

    return EncodeResult(master_key=master_key, shamir_shares=shares, shard_nonces=nonces,
                        shards=enc, padding=padding, file_mac=mac, file_sha256=sha,
                        size_bytes=len(data), version=version, timings=timings,
                        memory_peak_mb=peak)


def decode(enc_shards: list[bytes], shard_indices: list[int], nonces: list[bytes],
           shamir_shares: list[tuple[int, int]], padding: int,
           expected_mac: Optional[str] = None) -> bytes:
    """
    Rebuild the plaintext from >= SHAMIR_K shares and >= RS_K encrypted shards.
    Every shard passed in is decrypted (and so authenticated), not only the
    first RS_K. Raises InvalidTag, ValueError or IntegrityError on failure.
    """
    master_key = shamir_reconstruct_key(shamir_shares[:SHAMIR_K])
    tasks = list(zip(nonces, enc_shards, shard_indices))
    with ThreadPoolExecutor(max_workers=max(1, min(len(tasks), _WORKERS))) as ex:
        raw = list(ex.map(lambda a: decrypt_shard(a[0], a[1], master_key, a[2]), tasks))
    data = rs_decode(raw, shard_indices, padding)
    if expected_mac is not None and not hmac.compare_digest(file_mac(master_key, data), expected_mac):
        raise IntegrityError("file MAC mismatch")
    return data


def hamming_bits(a: bytes, b: bytes) -> int:
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))
