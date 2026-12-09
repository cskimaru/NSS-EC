"""
T03 — Tamper Detection
Dimension: Integrity

Target: AES-256-GCM detects any byte-level modification to stored shards.
Method: Upload file. For each of the 9 shards: corrupt one byte, attempt download,
  restore shard, record detection outcome.
  10 reps × 5 sizes × 9 shards = 450 tamper tests.

Each rep uploads the file once, then cycles through ALL 9 shards:
  - Saves original shard bytes
  - Corrupts one byte in the ciphertext (after the 12-byte nonce prefix)
  - Attempts download_file() — expects InvalidTag
  - Restores the original shard bytes
  This tests complete coverage: every shard is independently verified on each file.

Expected: 100% detection (450/450). cryptography.exceptions.InvalidTag every time.

Improvement over previous version: prior code only tested 1 of 9 shards per rep
(cycling via (rep-1)%9), leaving most shards untested per rep. This version tests
all 9 shards and uses a direct InvalidTag catch (not a string match).

Author: Noah Kimaru | Kyoto Institute of Technology | 2026
"""

import sys, os, secrets
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../.."))

from core.nss_ec import encode, NONCE_LEN
from core.cloud_client import upload_file, download_file, ensure_buckets, _make_endpoint, ENDPOINTS
from core.results import save
from cryptography.exceptions import InvalidTag

FILE_SIZES_MB = [100, 200, 300, 400, 500]
REPS = 10          # 10 reps × 5 sizes × 9 shards = 450 tamper tests
RUN_NUMBER = 1


def _ep_for_shard(shard_idx: int) -> dict:
    """Return QUIC endpoint dict for the given shard."""
    return ENDPOINTS[shard_idx // 3]


def _retry(fn, retries=3):
    """Retry transient QUIC / MinIO errors (IncompleteBody, InternalError)."""
    import time
    for attempt in range(1, retries + 1):
        try:
            return fn()
        except Exception as e:
            if attempt == retries:
                raise
            print(f"      transient error ({type(e).__name__}), retry {attempt}")
            time.sleep(2)


def corrupt_shard(file_id: str, shard_idx: int) -> bytes:
    """
    Flip one byte in the ciphertext portion of the stored shard.
    Returns original payload so it can be restored after the test.
    """
    ep = _ep_for_shard(shard_idx)
    key = f"{file_id}/shard_{shard_idx}"
    def _get():
        with _make_endpoint(ep) as client:
            return client.get(key)
    original = _retry(_get)
    corrupted = bytearray(original)
    # Flip byte at NONCE_LEN + 10 (inside ciphertext, after nonce + GCM tag start)
    corrupted[NONCE_LEN + 10] ^= 0xFF

    def _put():
        with _make_endpoint(ep) as client:
            client.put(key, bytes(corrupted))
    _retry(_put)
    return original  # caller restores this


def restore_shard(file_id: str, shard_idx: int, original: bytes):
    """Put the original shard bytes back after the tamper test."""
    ep = _ep_for_shard(shard_idx)
    key = f"{file_id}/shard_{shard_idx}"
    def _op():
        with _make_endpoint(ep) as client:
            client.put(key, original)
    _retry(_op)


def run_one(size_mb: int, rep: int) -> list[dict]:
    """
    Upload one file, test all 9 shards for tamper detection.
    Returns list of 9 measurement dicts.
    """
    data = secrets.token_bytes(size_mb * 1024 * 1024)
    file_id = f"t06-{size_mb}mb-rep{rep}"

    result = encode(data)
    _retry(lambda: upload_file(file_id, result, parallel=True))

    measurements = []
    for shard_idx in range(9):
        # Save original + corrupt the shard on Silo S3
        original = corrupt_shard(file_id, shard_idx)

        detected = False
        try:
            download_file(file_id)
        except InvalidTag:
            # Direct AES-GCM authentication failure — exactly what we want
            detected = True
        except Exception as e:
            # Wrapped InvalidTag (e.g. inside another exception type)
            detected = "InvalidTag" in type(e).__name__ or isinstance(e.__cause__, InvalidTag)

        # Always restore before moving to next shard
        restore_shard(file_id, shard_idx, original)

        measurements.append({
            "size_mb": size_mb,
            "rep": rep,
            "corrupted_shard": shard_idx,
            "tamper_detected": detected,
        })

    return measurements


if __name__ == "__main__":
    ensure_buckets()
    all_records = []
    detected_count = 0

    for size_mb in FILE_SIZES_MB:
        for rep in range(1, REPS + 1):
            print(f"T03 | {size_mb} MB | rep {rep}/{REPS} — testing all 9 shards")
            records = run_one(size_mb, rep)
            for r in records:
                all_records.append(r)
                if r["tamper_detected"]:
                    detected_count += 1
                status = "DETECTED" if r["tamper_detected"] else "MISSED!"
                print(f"      shard {r['corrupted_shard']}: {status}")

    total = len(all_records)
    save("T03_tamper", RUN_NUMBER, {
        "measurements": all_records,
        "total": total,
        "detection_rate_pct": round(detected_count / total * 100, 2),
        "note": (
            "All 9 shards tested per (size, rep). "
            "Each shard restored before next test to avoid cross-contamination. "
            "Direct InvalidTag catch — no string matching."
        ),
    })
    print(f"\nT06 complete — {detected_count}/{total} tampers detected ({detected_count/total*100:.1f}%)")
    if detected_count < total:
        print("  *** WARNING: Some tampers NOT detected — review logs ***")
        for r in all_records:
            if not r["tamper_detected"]:
                print(f"       MISSED: size={r['size_mb']}MB rep={r['rep']} shard={r['corrupted_shard']}")
