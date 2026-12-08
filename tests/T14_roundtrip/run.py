"""
T14 — Full Roundtrip Latency Breakdown
Dimension: Performance / Latency Profiling

TARGET
======
Quantify the wall-clock contribution of every pipeline stage end-to-end:
  encode → upload → download → decode
so the thesis can report where time is spent and what limits throughput.

BACKGROUND
==========
NSS-EC wraps four sequential stages:
  1. Encode  — RS(9,6) sharding + AES-256-GCM per shard + Shamir split
  2. Upload  — 9 shards + 3 key bundles → 3 CSPs (QUIC, parallel)
  3. Download — fetch shards + key bundles from 3 CSPs (QUIC, parallel)
  4. Decode  — Shamir reconstruct + AES-256-GCM decrypt + RS recombine

Prior tests (T12, T13) measured upload throughput. No test has broken the
full roundtrip into these four phases simultaneously across file sizes.
This test fills that gap.

WHAT THIS TEST MEASURES
========================
For each (size_mb, rep):
  - encode_ms      : time for encode() — RS + AES + Shamir
  - upload_s       : time for upload_file() across all 3 CSPs (parallel)
  - download_s     : time for download_file() from all 3 CSPs (parallel)
  - decode_ms      : time for decode() — Shamir + AES + RS recombine
  - roundtrip_s    : total wall clock (encode + upload + download + decode)
  - upload_mb_s    : size_mb / upload_s   (upload throughput)
  - roundtrip_mb_s : size_mb / roundtrip_s (effective throughput)
  - hash_match     : SHA-256 of decoded == SHA-256 of original

DESIGN
======
Sizes  : 100, 200, 300, 400, 500, 600, 700, 800, 900, 1000 MB
Reps   : 10 per size
Total  : 10 × 10 = 100 measurements

Network: standard (no tc-netem RTT injection) — baseline QUIC transport

Author: Noah Kimaru | Kyoto Institute of Technology | 2026
"""

import sys, os, time, hashlib, secrets
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../.."))

from core.nss_ec import encode, decode
from core.cloud_client import upload_file, download_file, ensure_buckets
from core.results import save

FILE_SIZES_MB = [100, 200, 300, 400, 500, 600, 700, 800, 900, 1000]
REPS = 10
RUN_NUMBER = 1


def run_one(size_mb: int, rep: int) -> dict:
    """Full roundtrip: generate → encode → upload → download → decode → verify."""
    data = secrets.token_bytes(size_mb * 1024 * 1024)
    orig_hash = hashlib.sha256(data).hexdigest()
    file_id = f"t14-{size_mb}mb-rep{rep}"

    # --- Stage 1: Encode ---
    t_enc_start = time.perf_counter()
    enc_result = encode(data)
    encode_ms = (time.perf_counter() - t_enc_start) * 1000

    # --- Stage 2: Upload ---
    t_up_start = time.perf_counter()
    upload_file(file_id, enc_result, parallel=True)
    upload_s = time.perf_counter() - t_up_start

    # --- Stage 3: Download ---
    t_dl_start = time.perf_counter()
    raw_encoded = download_file(file_id, available_csps=[0, 1, 2])
    download_s = time.perf_counter() - t_dl_start

    # --- Stage 4: Decode ---
    t_dec_start = time.perf_counter()
    recovered = decode(raw_encoded) if not isinstance(raw_encoded, bytes) else raw_encoded
    decode_ms = (time.perf_counter() - t_dec_start) * 1000

    # Total roundtrip
    roundtrip_s = (encode_ms / 1000) + upload_s + download_s + (decode_ms / 1000)

    recovered_hash = hashlib.sha256(recovered).hexdigest()

    return {
        "size_mb": size_mb,
        "rep": rep,
        "encode_ms": round(encode_ms, 2),
        "upload_s": round(upload_s, 3),
        "download_s": round(download_s, 3),
        "decode_ms": round(decode_ms, 2),
        "roundtrip_s": round(roundtrip_s, 3),
        "upload_mb_s": round(size_mb / upload_s, 2) if upload_s > 0 else 0,
        "roundtrip_mb_s": round(size_mb / roundtrip_s, 2) if roundtrip_s > 0 else 0,
        "hash_match": recovered_hash == orig_hash,
        "recovered_hash": recovered_hash,
        "original_hash": orig_hash,
        # Phase fractions (for thesis pie chart)
        "encode_pct": round((encode_ms / 1000) / roundtrip_s * 100, 1) if roundtrip_s > 0 else 0,
        "upload_pct": round(upload_s / roundtrip_s * 100, 1) if roundtrip_s > 0 else 0,
        "download_pct": round(download_s / roundtrip_s * 100, 1) if roundtrip_s > 0 else 0,
        "decode_pct": round((decode_ms / 1000) / roundtrip_s * 100, 1) if roundtrip_s > 0 else 0,
    }


if __name__ == "__main__":
    ensure_buckets()
    records = []
    success = 0
    total = len(FILE_SIZES_MB) * REPS
    done = 0

    print("=" * 70)
    print("T14 — Full Roundtrip Latency Breakdown")
    print(f"  {len(FILE_SIZES_MB)} sizes × {REPS} reps = {total} measurements")
    print("  Stages: encode → upload → download → decode")
    print("=" * 70)

    for size_mb in FILE_SIZES_MB:
        for rep in range(1, REPS + 1):
            done += 1
            print(f"  [{done}/{total}] {size_mb} MB | rep {rep}")
            r = run_one(size_mb, rep)
            records.append(r)
            if r["hash_match"]:
                success += 1
            print(
                f"    encode={r['encode_ms']:.0f}ms  "
                f"upload={r['upload_s']:.2f}s  "
                f"download={r['download_s']:.2f}s  "
                f"decode={r['decode_ms']:.0f}ms  "
                f"rt={r['roundtrip_s']:.2f}s  "
                f"{'✓' if r['hash_match'] else 'HASH FAIL'}"
            )

    # Compute per-size means for summary
    from collections import defaultdict
    by_size: dict = defaultdict(list)
    for r in records:
        by_size[r["size_mb"]].append(r)

    size_summary = {}
    for sz, rows in sorted(by_size.items()):
        n = len(rows)
        size_summary[f"{sz}MB"] = {
            "mean_encode_ms": round(sum(r["encode_ms"] for r in rows) / n, 1),
            "mean_upload_s": round(sum(r["upload_s"] for r in rows) / n, 3),
            "mean_download_s": round(sum(r["download_s"] for r in rows) / n, 3),
            "mean_decode_ms": round(sum(r["decode_ms"] for r in rows) / n, 1),
            "mean_roundtrip_s": round(sum(r["roundtrip_s"] for r in rows) / n, 3),
            "mean_upload_mb_s": round(sum(r["upload_mb_s"] for r in rows) / n, 2),
            "mean_roundtrip_mb_s": round(sum(r["roundtrip_mb_s"] for r in rows) / n, 2),
        }

    # Overall phase dominance (mean across all measurements)
    all_n = len(records)
    overall_encode_pct = round(sum(r["encode_pct"] for r in records) / all_n, 1)
    overall_upload_pct = round(sum(r["upload_pct"] for r in records) / all_n, 1)
    overall_download_pct = round(sum(r["download_pct"] for r in records) / all_n, 1)
    overall_decode_pct = round(sum(r["decode_pct"] for r in records) / all_n, 1)

    save("T14_roundtrip", RUN_NUMBER, {
        "measurements": records,
        "total": total,
        "hash_match_rate_pct": round(success / total * 100, 2),
        "per_size_summary": size_summary,
        "phase_dominance": {
            "mean_encode_pct": overall_encode_pct,
            "mean_upload_pct": overall_upload_pct,
            "mean_download_pct": overall_download_pct,
            "mean_decode_pct": overall_decode_pct,
            "note": "Mean % of roundtrip_s each stage consumed, averaged across all measurements",
        },
        "methodology": (
            "10 file sizes × 10 reps. Standard QUIC transport (no RTT injection). "
            "All 3 CSPs online. Parallel upload and download. "
            "roundtrip_s = encode_ms/1000 + upload_s + download_s + decode_ms/1000."
        ),
    })

    print(f"\nT14 complete — {total} measurements  |  hash_match {success}/{total}")
    print(f"  Phase dominance (mean %):")
    print(f"    encode={overall_encode_pct}%  upload={overall_upload_pct}%  "
          f"download={overall_download_pct}%  decode={overall_decode_pct}%")
