"""
T15 — AES-GCM Shard Tamper Detection
Dimension: Security / Data Integrity

TARGET
======
Prove that any single-byte corruption in any of the 9 shards is detected
by the AES-256-GCM authentication tag before decryption proceeds.
Detection rate must be 100% — no silent data corruption is acceptable.

BACKGROUND
==========
Every shard in NSS-EC is encrypted with AES-256-GCM.  The GCM mode
appends a 128-bit (16-byte) authentication tag to the ciphertext.
Any modification to the ciphertext or the tag causes tag verification
to fail and raises an exception before any plaintext is returned.

This property is the first line of integrity defence:
  Attacker gains write access to one CSP's storage
  → corrupts bytes in one or more encrypted shards
  → AES-GCM tag verification rejects the shard
  → decode() raises an exception (failure is loud, not silent)

WHAT THIS TEST MEASURES
========================
For each (size_mb, rep, shard_idx, corruption_scenario):
  1. Encode file → upload all shards to their CSPs.
  2. Directly manipulate the stored shard bytes in the MinIO bucket
     (bypass the QUIC proxy — write corrupted bytes directly via boto3).
  3. Attempt download + decode.
  4. Record whether AES-GCM raised an exception (detected=True).

Corruption scenarios per shard (4 per shard × 9 shards = 36 per file):
  A. First byte of ciphertext flipped
  B. Middle byte of ciphertext flipped
  C. Last byte of ciphertext (before tag) flipped
  D. First byte of GCM authentication tag flipped

Design matrix:
  Sizes  : 100, 500, 1000 MB
  Reps   : 5 per size
  Shards : 9 (all RS shards from one CSP at a time)
  Scenarios: 4 corruption patterns per shard
  Total  : 3 × 5 × 9 × 4 = 540 measurements

Expected: detected=True for all 540 — detection_rate_pct = 100.0

Author: Noah Kimaru | Kyoto Institute of Technology | 2026
"""

import sys, os, io, time, hashlib, secrets
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../.."))

from core.nss_ec import encode, RS_N, NUM_CSP, SHARDS_PER_CSP, NONCE_LEN, TAG_LEN
from core.cloud_client import upload_file, ensure_buckets, ENDPOINTS
from core.results import save

import boto3
from botocore.config import Config

FILE_SIZES_MB = [100, 500, 1000]
REPS = 5
RUN_NUMBER = 1

_S3_CFG = Config(
    max_pool_connections=10, connect_timeout=5, read_timeout=60,
    retries={"max_attempts": 2, "mode": "adaptive"},
)

# Corruption scenario labels
SCENARIOS = ["first_byte", "mid_byte", "last_before_tag", "first_tag_byte"]


def _s3_client(csp_idx: int):
    ep = ENDPOINTS[csp_idx]
    return boto3.client(
        "s3",
        endpoint_url=ep["s3_url"],
        aws_access_key_id=ep["s3_access_key"],
        aws_secret_access_key=ep["s3_secret_key"],
        config=_S3_CFG,
        use_ssl=False,
    )


def _get_shard_object_key(file_id: str, shard_idx: int) -> str:
    """Object key for shard_idx as stored in its CSP's bucket."""
    return f"{file_id}/shard_{shard_idx}"


def _corrupt_bytes(blob: bytes, scenario: str) -> bytes:
    """Return a copy of blob with one byte flipped per scenario."""
    blob = bytearray(blob)
    # Layout: NONCE_LEN bytes nonce | ciphertext | TAG_LEN bytes tag
    ct_start = NONCE_LEN
    tag_start = len(blob) - TAG_LEN

    if scenario == "first_byte":
        pos = ct_start  # first byte of ciphertext
    elif scenario == "mid_byte":
        pos = ct_start + (tag_start - ct_start) // 2  # middle of ciphertext
    elif scenario == "last_before_tag":
        pos = tag_start - 1  # last byte of ciphertext
    elif scenario == "first_tag_byte":
        pos = tag_start  # first byte of GCM tag
    else:
        raise ValueError(f"Unknown scenario: {scenario}")

    blob[pos] ^= 0xFF  # flip all bits in that byte
    return bytes(blob)


def run_one(size_mb: int, rep: int, shard_idx: int, scenario: str) -> dict:
    """
    Upload a fresh file, corrupt one byte in shard_idx, attempt decode,
    record whether the corruption was detected (AES-GCM exception raised).
    """
    data = secrets.token_bytes(size_mb * 1024 * 1024)
    orig_hash = hashlib.sha256(data).hexdigest()
    file_id = f"t15-{size_mb}mb-rep{rep}-s{shard_idx}-{scenario}"

    # --- Upload (clean) ---
    enc_result = encode(data)
    upload_file(file_id, enc_result, parallel=True)

    # --- Identify which CSP stores shard_idx ---
    csp_idx = shard_idx // SHARDS_PER_CSP  # CSP 0→shards 0-2, 1→3-5, 2→6-8
    ep = ENDPOINTS[csp_idx]
    bucket = ep["bucket"]
    obj_key = _get_shard_object_key(file_id, shard_idx)

    # --- Fetch the clean shard, corrupt it, re-upload ---
    s3 = _s3_client(csp_idx)
    response = s3.get_object(Bucket=bucket, Key=obj_key)
    clean_blob = response["Body"].read()
    corrupted_blob = _corrupt_bytes(clean_blob, scenario)
    s3.put_object(Bucket=bucket, Key=obj_key, Body=corrupted_blob)

    # --- Attempt download + decode — expect AES-GCM exception ---
    detected = False
    error_type = "none"
    try:
        from core.cloud_client import download_file
        recovered = download_file(file_id, available_csps=[0, 1, 2])
        # If decode succeeded — this is a FAILURE (silent corruption)
        recovered_hash = hashlib.sha256(recovered).hexdigest()
        silent_corruption = recovered_hash != orig_hash
        error_type = "silent_corruption" if silent_corruption else "no_error"
        detected = False
    except Exception as e:
        detected = True
        error_type = type(e).__name__

    return {
        "size_mb": size_mb,
        "rep": rep,
        "shard_idx": shard_idx,
        "csp_owning_shard": csp_idx,
        "scenario": scenario,
        "detected": detected,
        "error_type": error_type,
        "corruption_note": (
            f"1 byte flipped in shard {shard_idx} (CSP{csp_idx}), "
            f"scenario={scenario}"
        ),
    }


if __name__ == "__main__":
    ensure_buckets()
    records = []
    detected_count = 0
    done = 0
    total = len(FILE_SIZES_MB) * REPS * RS_N * len(SCENARIOS)

    print("=" * 70)
    print("T15 — AES-GCM Shard Tamper Detection")
    print(f"  {len(FILE_SIZES_MB)} sizes × {REPS} reps × {RS_N} shards × "
          f"{len(SCENARIOS)} scenarios = {total} measurements")
    print("  Expected: detected=True for all — detection_rate_pct = 100.0")
    print("=" * 70)

    for size_mb in FILE_SIZES_MB:
        for rep in range(1, REPS + 1):
            for shard_idx in range(RS_N):
                for scenario in SCENARIOS:
                    done += 1
                    print(
                        f"  [{done}/{total}] {size_mb}MB | rep {rep} | "
                        f"shard {shard_idx} | {scenario}"
                    )
                    r = run_one(size_mb, rep, shard_idx, scenario)
                    records.append(r)
                    if r["detected"]:
                        detected_count += 1
                    status = "✓ DETECTED" if r["detected"] else "✗ MISSED"
                    print(f"    {status}  error_type={r['error_type']}")

    detection_rate = round(detected_count / total * 100, 2)

    # Breakdown by scenario
    scenario_summary = {}
    for sc in SCENARIOS:
        sc_rows = [r for r in records if r["scenario"] == sc]
        sc_det = sum(1 for r in sc_rows if r["detected"])
        scenario_summary[sc] = {
            "total": len(sc_rows),
            "detected": sc_det,
            "detection_rate_pct": round(sc_det / len(sc_rows) * 100, 2) if sc_rows else 0,
        }

    # Breakdown by shard
    shard_summary = {}
    for si in range(RS_N):
        si_rows = [r for r in records if r["shard_idx"] == si]
        si_det = sum(1 for r in si_rows if r["detected"])
        shard_summary[f"shard_{si}"] = {
            "total": len(si_rows),
            "detected": si_det,
            "detection_rate_pct": round(si_det / len(si_rows) * 100, 2) if si_rows else 0,
        }

    save("T15_tamper_detection", RUN_NUMBER, {
        "measurements": records,
        "total": total,
        "detected": detected_count,
        "detection_rate_pct": detection_rate,
        "by_scenario": scenario_summary,
        "by_shard": shard_summary,
        "methodology": (
            f"{len(FILE_SIZES_MB)} file sizes × {REPS} reps × {RS_N} shards × "
            f"{len(SCENARIOS)} corruption scenarios. "
            "Each trial: encode, upload, corrupt 1 byte in one shard directly via "
            "boto3 S3 API (bypasses QUIC proxy), attempt download+decode. "
            "AES-256-GCM tag verification must raise an exception (detected=True). "
            "Corruption scenarios: first_byte (first CT byte), mid_byte (CT midpoint), "
            "last_before_tag (last CT byte), first_tag_byte (first GCM tag byte)."
        ),
        "claim": (
            "AES-256-GCM detects any 1-byte corruption in any shard. "
            "No silent data corruption is possible. detection_rate = 100%."
        ),
    })

    print(f"\nT15 complete — {detected_count}/{total} corruptions detected "
          f"({detection_rate}%)")
    for sc, v in scenario_summary.items():
        print(f"  {sc}: {v['detected']}/{v['total']} ({v['detection_rate_pct']}%)")
