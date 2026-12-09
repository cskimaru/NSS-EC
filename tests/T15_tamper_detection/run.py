"""
T15 — AES-GCM Shard Tamper Detection + Download-Path Failure
Dimension: Security / Data Integrity

TARGET
======
Show that any 1-byte modification of a stored shard is detected, and that a
corrupted file never decodes silently.

WHAT THE DOWNLOAD PATH DOES (core/cloud_client.download_file)
============================================================
download_file() reads the FIRST 6 shards of the available CSPs (shards 0-5 when
all three CSPs are up) and decodes them. It does not read parity shards 6-8
and it does not skip a shard that fails authentication: a corrupted data shard
makes decrypt_shard() raise InvalidTag and the download fails. Therefore a
download-level test cannot show detection for shards 6-8, because those shards
are never read. Detection is measured on the stored object itself.

SUB-TEST A — shard-level AES-GCM detection (9 shards x 4 scenarios per file)
  1. Corrupt one byte of one stored shard (direct S3 access to the MinIO node).
  2. Read the shard back from the MinIO node and decrypt it with the correct
     HKDF-derived key and its nonce. AES-GCM must raise InvalidTag.
     -> shard_aes_detected (primary measure, all 9 shards)
  3. Also run download_file() and record what happened:
     shard_read_by_download = shard index < 6; download_outcome.
  4. Restore the clean shard (the next trial reuses the same upload).

SUB-TEST B — multi-shard corruption (4 shards)
  Corrupt all 3 shards of one CSP plus the first shard of the next CSP
  (4 shards, 5 valid < RS k=6). download_file() must fail; the error type is
  recorded. The shards are restored afterwards.

DESIGN
======
  Sizes 100, 500, 1000 MB; 5 reps; one upload per (size, rep) = 15 uploads.
  Sub-test A: 3 x 5 x 9 shards x 4 scenarios = 540 measurements.
  Sub-test B: 3 x 5 x 3 primary CSPs         =  45 measurements.

Expected: shard_aes_detected True in 540/540; sub-test B decode fails 45/45.

Author: Noah Kimaru | Kyoto Institute of Technology | 2026
"""

import sys, os, time, hashlib, secrets
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../.."))

from core.nss_ec import encode, derive_shard_key, RS_N, NUM_CSP, SHARDS_PER_CSP, NONCE_LEN, TAG_LEN
from core.cloud_client import (upload_file, download_file, ensure_buckets, ENDPOINTS,
                               delete_file_objects, _make_endpoint)
from core.results import save
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

FILE_SIZES_MB = [100, 500, 1000]
REPS = 5
RUN_NUMBER = 1
SCENARIOS = ["first_byte", "mid_byte", "last_before_tag", "first_tag_byte"]


def _shard_key(file_id: str, shard_idx: int) -> str:
    return f"{file_id}/shard_{shard_idx}"


def _retry(fn, retries=3):
    """Retry transient QUIC / MinIO errors (IncompleteBody, InternalError)."""
    for attempt in range(1, retries + 1):
        try:
            return fn()
        except Exception as e:
            if attempt == retries:
                raise
            print(f"      transient error ({type(e).__name__}), retry {attempt}")
            time.sleep(2)


def _get(shard_idx: int, file_id: str) -> bytes:
    def op():
        with _make_endpoint(ENDPOINTS[shard_idx // SHARDS_PER_CSP]) as c:
            return c.get(_shard_key(file_id, shard_idx))
    return _retry(op)


def _put(shard_idx: int, file_id: str, blob: bytes):
    def op():
        with _make_endpoint(ENDPOINTS[shard_idx // SHARDS_PER_CSP]) as c:
            c.put(_shard_key(file_id, shard_idx), blob)
    _retry(op)


def _corrupt_bytes(blob: bytes, scenario: str) -> bytes:
    """Return a copy of blob (nonce + ciphertext + tag) with one byte flipped."""
    b = bytearray(blob)
    ct_start, tag_start = NONCE_LEN, len(b) - TAG_LEN
    pos = {"first_byte": ct_start,
           "mid_byte": ct_start + (tag_start - ct_start) // 2,
           "last_before_tag": tag_start - 1,
           "first_tag_byte": tag_start}[scenario]
    b[pos] ^= 0xFF
    return bytes(b)


def _aes_detects(blob: bytes, master_key: bytes, shard_idx: int) -> bool:
    """True if AES-GCM rejects the stored shard (InvalidTag)."""
    key = derive_shard_key(master_key, shard_idx)
    try:
        AESGCM(key).decrypt(blob[:NONCE_LEN], blob[NONCE_LEN:], None)
        return False
    except InvalidTag:
        return True


def _upload_with_retry(file_id, enc_result, retries=3):
    for attempt in range(1, retries + 1):
        try:
            upload_file(file_id, enc_result, parallel=True)
            return attempt
        except Exception as e:
            if attempt == retries:
                raise
            print(f"      upload attempt {attempt} failed ({type(e).__name__}), retrying...")
            time.sleep(2)


def _download_outcome(file_id, orig_hash):
    try:
        out = download_file(file_id, available_csps=[0, 1, 2])
        return "ok" if hashlib.sha256(out).hexdigest() == orig_hash else "silent_corruption"
    except InvalidTag:
        return "InvalidTag"
    except Exception as e:
        return type(e).__name__


def run_shard_a(size_mb, rep, shard_idx, scenario, orig_hash, file_id, master_key, clean_blob) -> dict:
    _put(shard_idx, file_id, _corrupt_bytes(clean_blob, scenario))
    try:
        stored = _get(shard_idx, file_id)                     # what is actually stored now
        stored_differs = stored != clean_blob
        aes_detected = _aes_detects(stored, master_key, shard_idx)
        outcome = _download_outcome(file_id, orig_hash)
    finally:
        _put(shard_idx, file_id, clean_blob)                  # always restore
    return {
        "sub_test": "A_single_shard", "size_mb": size_mb, "rep": rep,
        "shard_idx": shard_idx, "csp_owning_shard": shard_idx // SHARDS_PER_CSP,
        "scenario": scenario,
        "stored_object_differs_from_clean": stored_differs,
        "shard_aes_detected": aes_detected,
        "shard_read_by_download": shard_idx < 6,
        "download_outcome": outcome,
        "silent_corruption": outcome == "silent_corruption",
    }


def run_threshold_breach(size_mb, rep, primary_csp, orig_hash, file_id, clean_blobs) -> dict:
    next_csp = (primary_csp + 1) % NUM_CSP
    targets = [primary_csp * SHARDS_PER_CSP + i for i in range(SHARDS_PER_CSP)] + [next_csp * SHARDS_PER_CSP]
    try:
        for si in targets:
            _put(si, file_id, _corrupt_bytes(clean_blobs[si], "first_byte"))
        outcome = _download_outcome(file_id, orig_hash)
    finally:
        for si in targets:
            _put(si, file_id, clean_blobs[si])
    return {
        "sub_test": "B_multi_shard", "size_mb": size_mb, "rep": rep,
        "primary_csp_fully_corrupted": primary_csp,
        "corrupted_shards": targets, "corrupted_count": len(targets),
        "valid_shards_remaining": RS_N - len(targets),
        "download_outcome": outcome,
        "system_failed_as_expected": outcome not in ("ok", "silent_corruption"),
        "silent_corruption": outcome == "silent_corruption",
    }


if __name__ == "__main__":
    ensure_buckets()
    A, B = [], []
    total_a = len(FILE_SIZES_MB) * REPS * RS_N * len(SCENARIOS)
    total_b = len(FILE_SIZES_MB) * REPS * NUM_CSP
    print("=" * 70)
    print("T15 — AES-GCM Shard Tamper Detection + Download-Path Failure")
    print(f"  Sub-test A: {total_a} measurements | Sub-test B: {total_b} measurements")
    print("=" * 70)

    done = 0
    for size_mb in FILE_SIZES_MB:
        for rep in range(1, REPS + 1):
            data = secrets.token_bytes(size_mb * 1024 * 1024)
            orig_hash = hashlib.sha256(data).hexdigest()
            enc = encode(data)
            file_id = f"t15-{size_mb}mb-r{rep}"
            print(f"\n  {size_mb} MB | rep {rep}: uploading once")
            _upload_with_retry(file_id, enc)
            clean = {si: _get(si, file_id) for si in range(RS_N)}   # clean stored shards

            try:
                for si in range(RS_N):
                    for sc in SCENARIOS:
                        done += 1
                        r = run_shard_a(size_mb, rep, si, sc, orig_hash, file_id, enc.master_key, clean[si])
                        A.append(r)
                        print(f"  [A {done}/{total_a}] shard {si} {sc:16s} "
                              f"{'AES-DETECTED' if r['shard_aes_detected'] else 'MISSED'}  "
                              f"read_by_download={r['shard_read_by_download']}  download={r['download_outcome']}")
                for pc in range(NUM_CSP):
                    r = run_threshold_breach(size_mb, rep, pc, orig_hash, file_id, clean)
                    B.append(r)
                    print(f"  [B] primary_csp={pc} 4 shards corrupted -> {r['download_outcome']} "
                          f"{'(failed as expected)' if r['system_failed_as_expected'] else '(UNEXPECTED)'}")
            finally:
                try:
                    delete_file_objects(file_id)
                except Exception as e:
                    print(f"      cleanup warning: {type(e).__name__}")

    aes_ok = sum(r["shard_aes_detected"] for r in A)
    b_ok = sum(r["system_failed_as_expected"] for r in B)
    silent = sum(r["silent_corruption"] for r in A + B)
    by_sc = {sc: {"total": sum(1 for r in A if r["scenario"] == sc),
                  "aes_detected": sum(1 for r in A if r["scenario"] == sc and r["shard_aes_detected"])} for sc in SCENARIOS}
    by_shard = {str(si): {"total": sum(1 for r in A if r["shard_idx"] == si),
                          "aes_detected": sum(1 for r in A if r["shard_idx"] == si and r["shard_aes_detected"]),
                          "read_by_download": si < 6} for si in range(RS_N)}
    save("T15_tamper_detection", RUN_NUMBER, {
        "sub_test_A_single_shard": {"measurements": A, "total": len(A), "aes_detected": aes_ok,
                                    "aes_detection_rate_pct": round(aes_ok / len(A) * 100, 2),
                                    "by_scenario": by_sc, "by_shard": by_shard},
        "sub_test_B_multi_shard": {"measurements": B, "total": len(B), "system_failed_as_expected": b_ok,
                                   "failure_rate_pct": round(b_ok / len(B) * 100, 2)},
        "silent_corruption_count": silent,
        "methodology": (
            "A: one byte of one stored shard flipped (4 positions); the stored object is read back and "
            "decrypted with the correct key; AES-GCM must raise InvalidTag (all 9 shards). download_file() is also "
            "run; it reads only shards 0-5, so shards 6-8 are not read by it. "
            "B: 4 shards corrupted (3 of one CSP + 1 of the next); download_file() must fail. "
            "Clean shards restored after every trial; one upload per (size, rep)."),
    })
    print(f"\nT15 complete: A AES-detected {aes_ok}/{len(A)}  B failed-as-expected {b_ok}/{len(B)}  silent corruption {silent}")
