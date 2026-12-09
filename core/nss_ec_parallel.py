"""
Parallel NSS-EC encode pipeline (RS(9,6) + AES-256-GCM per shard).

Same output format as core.nss_ec.encode(): returns an EncodeResult that
upload_file() and decode() accept unchanged. core/nss_ec.py is NOT modified.

Three encode variants are provided so the speed-up can be measured
apples-to-apples on the same input:

  encode_sequential()  SHA-256 -> RS -> AES shard 0..8 one after another,
                       single thread. Reference for the original design.
  core.nss_ec.encode() (existing) RS single-threaded, AES shards in a thread pool.
  encode_parallel()    SHA-256, RS and AES all run concurrently in one thread pool:
    1. SHA-256 of the plaintext runs in its own thread (hashlib releases the
       GIL for buffers > 2 KiB).
    2. Reed-Solomon is split along the byte axis into sub-ranges. RS is applied
       independently at every byte offset, so encoding sub-ranges separately and
       concatenating gives byte-identical parity to one big call (checked by
       verify_equivalence()). zfec releases the GIL inside encode (verified in
       zfec 1.6.0 _fecmodule.c), so the sub-ranges run on separate cores.
    3. Data shards 0..5 are slices of the padded input, so their AES-GCM
       encryption starts immediately, overlapping the parity computation.
       Parity shards 6..8 are encrypted as soon as their parity is assembled.
    AES-GCM stays one message per shard (one nonce, one tag), so the stored
    format and the security properties are unchanged.

Author: Noah Kimaru | Kyoto Institute of Technology | 2026
"""

import hashlib
import multiprocessing
import secrets
import time
from concurrent.futures import ThreadPoolExecutor, wait

import zfec

from core.nss_ec import (
    RS_K, RS_N, AES_KEY_LEN, EncodeResult,
    shamir_split_key, encrypt_shard, rs_encode, decrypt_shard,
)

DEFAULT_WORKERS = multiprocessing.cpu_count()
RS_SUBRANGE_BYTES = 4 * 1024 * 1024   # per-task RS slice per data block (cache friendly)


def _padded(data: bytes):
    rem = len(data) % RS_K
    pad = (RS_K - rem) % RS_K
    return (data + b"\x00" * pad if pad else data), pad


def _rs_parity_range(blocks, a: int, b: int):
    """Parity blocks (indices RS_K..RS_N-1) for byte range [a, b) of every data block."""
    enc = zfec.Encoder(RS_K, RS_N)
    return enc.encode([blk[a:b] for blk in blocks], list(range(RS_K, RS_N)))


def encode_sequential(data: bytes) -> EncodeResult:
    """Reference single-threaded pipeline: hash, RS, then AES shard by shard."""
    t0 = time.perf_counter()
    file_hash = hashlib.sha256(data).hexdigest()
    master_key = secrets.token_bytes(AES_KEY_LEN)
    t1 = time.perf_counter()
    raw_shards, padding = rs_encode(data)
    t2 = time.perf_counter()
    nonces, enc = [], []
    for i, shard in enumerate(raw_shards):
        n, ct = encrypt_shard(shard, master_key, i)
        nonces.append(n)
        enc.append(ct)
    t3 = time.perf_counter()
    shares = shamir_split_key(master_key)
    t4 = time.perf_counter()
    return EncodeResult(
        master_key=master_key, shamir_shares=shares, shard_nonces=nonces,
        shards=enc, padding=padding, file_hash=file_hash,
        timings={
            "sha256_ms": (t1 - t0) * 1000, "rs_encode_ms": (t2 - t1) * 1000,
            "aes_encrypt_ms": (t3 - t2) * 1000, "shamir_split_ms": (t4 - t3) * 1000,
            "total_encode_ms": (t4 - t0) * 1000,
        },
    )


def encode_parallel(data: bytes, workers: int = DEFAULT_WORKERS) -> EncodeResult:
    """Fully overlapped pipeline (see module docstring)."""
    t0 = time.perf_counter()
    master_key = secrets.token_bytes(AES_KEY_LEN)
    padded, padding = _padded(data)
    chunk = len(padded) // RS_K
    mv = memoryview(padded)
    blocks = [mv[i * chunk:(i + 1) * chunk] for i in range(RS_K)]

    nonces = [None] * RS_N
    enc = [None] * RS_N
    tm = {}

    def aes_task(idx: int, shard: bytes):
        n, ct = encrypt_shard(shard, master_key, idx)
        return idx, n, ct

    with ThreadPoolExecutor(max_workers=workers) as ex:
        f_hash = ex.submit(lambda: hashlib.sha256(data).hexdigest())

        # RS sub-range tasks (parity only)
        ranges = [(a, min(a + RS_SUBRANGE_BYTES, chunk))
                  for a in range(0, chunk, RS_SUBRANGE_BYTES)]
        f_rs = [ex.submit(_rs_parity_range, blocks, a, b) for a, b in ranges]

        # AES for data shards starts immediately (overlaps the parity work)
        f_aes = [ex.submit(aes_task, i, bytes(blocks[i])) for i in range(RS_K)]

        # Assemble parity as RS tasks finish, then encrypt parity shards
        wait(f_rs)
        tm["rs_done_ms"] = (time.perf_counter() - t0) * 1000
        parts = [f.result() for f in f_rs]
        for j in range(RS_N - RS_K):
            shard = b"".join(p[j] for p in parts)
            f_aes.append(ex.submit(aes_task, RS_K + j, shard))

        for f in f_aes:
            idx, n, ct = f.result()
            nonces[idx] = n
            enc[idx] = ct
        file_hash = f_hash.result()

    t1 = time.perf_counter()
    shares = shamir_split_key(master_key)
    tm["shamir_split_ms"] = (time.perf_counter() - t1) * 1000
    tm["total_encode_ms"] = (time.perf_counter() - t0) * 1000
    tm["workers"] = workers
    return EncodeResult(
        master_key=master_key, shamir_shares=shares, shard_nonces=nonces,
        shards=enc, padding=padding, file_hash=file_hash, timings=tm,
    )


def verify_equivalence(data: bytes, workers: int = DEFAULT_WORKERS) -> dict:
    """
    Correctness gate. Returns booleans; the caller must abort if any is False.
      raw_shards_identical : decrypting encode_parallel() output gives exactly the
                             shards produced by the original rs_encode()
      hash_identical       : file_hash equals SHA-256 of the plaintext
      roundtrip_ok         : core.nss_ec.decode() on the parallel output (using the
                             last RS_K shards, i.e. including all parity) returns data
    """
    from core.nss_ec import decode
    ref_shards, _ = rs_encode(data)
    r = encode_parallel(data, workers)
    dec = [decrypt_shard(r.shard_nonces[i], r.shards[i], r.master_key, i) for i in range(RS_N)]
    raw_ok = all(dec[i] == ref_shards[i] for i in range(RS_N))
    idx = list(range(RS_N - RS_K, RS_N))          # shards 3..8: 3 data + 3 parity
    out = decode([r.shards[i] for i in idx], idx, [r.shard_nonces[i] for i in idx],
                 r.shamir_shares, r.padding)
    return {
        "raw_shards_identical": raw_ok,
        "hash_identical": r.file_hash == hashlib.sha256(data).hexdigest(),
        "roundtrip_ok": out == data,
    }
