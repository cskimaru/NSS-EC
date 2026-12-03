"""
T04 — Erasure Coding Recovery
Dimension: Availability

Target: Confirm RS(9,6) recovery: any 6-of-9 shards reconstruct original data.
  Enumerate all C(9,6)=84 shard combinations. Each must succeed.
  Also confirm: any 5-of-9 (below threshold) fails to reconstruct.
  Measure decode latency per combination and encode throughput.
  10 sizes × 10 reps.

Expected: 84/84 six-shard combos succeed; 5-shard combos fail.
Quantitative: encode throughput MB/s, mean/min/max decode latency ms per combo.

Author: Noah Kimaru | Kyoto Institute of Technology | 2026
"""

import sys, os, secrets, hashlib, time, random
import itertools
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../.."))

from core.nss_ec import encode, rs_decode, decrypt_shard, RS_K, RS_N, derive_shard_key
from core.results import save

FILE_SIZES_MB = [100, 200, 300, 400, 500, 600, 700, 800, 900, 1000]
REPS = 10
RUN_NUMBER = 1


def try_rs_recover_timed(result, shard_indices: list[int], data: bytes) -> tuple[bool, float]:
    """Attempt RS decode from exactly the given shard indices. Returns (success, decode_ms)."""
    shards_subset = [result.shards[i] for i in shard_indices]
    plaintext_shards = []
    for idx, raw in zip(shard_indices, shards_subset):
        try:
            pt = decrypt_shard(result.shard_nonces[idx], raw, result.master_key, idx)
            plaintext_shards.append(pt)
        except Exception:
            return False, 0.0

    t0 = time.perf_counter()
    try:
        recovered = rs_decode(plaintext_shards, shard_indices, result.padding)
        decode_ms = (time.perf_counter() - t0) * 1000
        ok = hashlib.sha256(recovered).hexdigest() == hashlib.sha256(data).hexdigest()
        return ok, round(decode_ms, 3)
    except Exception:
        return False, 0.0


def run_one(size_mb: int, rep: int) -> dict:
    data = secrets.token_bytes(size_mb * 1024 * 1024)

    t_enc = time.perf_counter()
    result = encode(data)
    encode_ms = round((time.perf_counter() - t_enc) * 1000, 1)
    encode_throughput_mb_s = round(size_mb / (encode_ms / 1000), 2)

    # Test all C(9,6)=84 combinations of 6 shards — record per-combo decode latency
    all_combos_6 = list(itertools.combinations(range(RS_N), RS_K))
    decode_times_ms = []
    success_6 = 0
    for c in all_combos_6:
        ok, dt = try_rs_recover_timed(result, list(c), data)
        if ok:
            success_6 += 1
            decode_times_ms.append(dt)

    decode_mean_ms = round(sum(decode_times_ms) / len(decode_times_ms), 3) if decode_times_ms else 0
    decode_min_ms  = round(min(decode_times_ms), 3) if decode_times_ms else 0
    decode_max_ms  = round(max(decode_times_ms), 3) if decode_times_ms else 0

    # Test 10 random 5-shard combos (below threshold — should all fail)
    all_combos_5 = list(itertools.combinations(range(RS_N), RS_K - 1))
    sample_5 = random.sample(all_combos_5, min(10, len(all_combos_5)))
    failures_5 = sum(1 for c in sample_5 if not try_rs_recover_timed(result, list(c), data)[0])

    return {
        "size_mb": size_mb,
        "rep": rep,
        "encode_ms": encode_ms,
        "encode_throughput_mb_s": encode_throughput_mb_s,
        "k6_success": success_6,
        "k6_total": len(all_combos_6),
        "decode_mean_ms": decode_mean_ms,
        "decode_min_ms": decode_min_ms,
        "decode_max_ms": decode_max_ms,
        "k5_failures": failures_5,
        "k5_sampled": len(sample_5),
        "rs_threshold_proven": success_6 == len(all_combos_6) and failures_5 == len(sample_5),
    }


if __name__ == "__main__":
    records = []
    proven = 0

    for size_mb in FILE_SIZES_MB:
        for rep in range(1, REPS + 1):
            print(f"T04 | {size_mb} MB | rep {rep}/{REPS}")
            r = run_one(size_mb, rep)
            records.append(r)
            if r["rs_threshold_proven"]:
                proven += 1
            status = "PASS" if r["rs_threshold_proven"] else "FAIL"
            print(f"      encode={r['encode_throughput_mb_s']} MB/s ({r['encode_ms']}ms)  "
                  f"decode mean={r['decode_mean_ms']}ms min={r['decode_min_ms']}ms max={r['decode_max_ms']}ms  "
                  f"6-shard={r['k6_success']}/84  5-shard-fail={r['k5_failures']}/{r['k5_sampled']}  {status}")

    total = len(records)
    all_encode_tp = [r["encode_throughput_mb_s"] for r in records]
    all_decode_means = [r["decode_mean_ms"] for r in records]

    save("T04_erasure_coding", RUN_NUMBER, {
        "measurements": records,
        "threshold_proven_pct": round(proven / total * 100, 2),
        "encode_throughput_mean_mb_s": round(sum(all_encode_tp) / len(all_encode_tp), 2),
        "encode_throughput_min_mb_s": round(min(all_encode_tp), 2),
        "encode_throughput_max_mb_s": round(max(all_encode_tp), 2),
        "decode_latency_mean_ms": round(sum(all_decode_means) / len(all_decode_means), 3),
    })
    print(f"\nT04 complete — RS(9,6) threshold proven in {proven}/{total} trials")
    print(f"  Encode throughput: mean={round(sum(all_encode_tp)/len(all_encode_tp),2)} MB/s")
    print(f"  Decode latency:    mean={round(sum(all_decode_means)/len(all_decode_means),3)} ms per combo")
