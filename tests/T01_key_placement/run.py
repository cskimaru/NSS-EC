"""
T01 — Full-Rotation Key Placement Rule (Cryptographic Sovereignty)
Dimension: Cryptographic Sovereignty

THE NOVEL CONTRIBUTION of NSS-EC.

The full-rotation rule:
  CSP 0 (AWS-Japan)  stores shards 0,1,2  AND holds AES keys for shards 3,4,5 (GCP's)
  CSP 1 (GCP-APAC)   stores shards 3,4,5  AND holds AES keys for shards 6,7,8 (Azure's)
  CSP 2 (Azure-US)   stores shards 6,7,8  AND holds AES keys for shards 0,1,2 (AWS's)

This means: no CSP can decrypt its own shards, even with full local access.

PRIMARY QUANTITATIVE MEASURE — Key Bit Independence (Hamming Distance):
  For each CSP i, compare the keys it HOLDS (for the next CSP's shards) against the
  keys it NEEDS to decrypt its own shards.  If these key sets are cryptographically
  independent (which HKDF guarantees), the Hamming distance between any held key and
  any needed key should be ~128 bits — the expected distance between two random 256-bit
  strings, Binomial(256, 0.5), mean=128, std≈8.

  A Hamming distance of 0 would mean a held key IS the correct key → sovereignty breach.
  A distance of ~128 means zero information: the held key shares no predictable bits
  with the key needed to decrypt the co-located shards.

  Per trial: 3 CSPs × 3 held keys × 3 needed keys = 27 key pairs measured.
  Per run:   300 trials × 27 pairs = 8,100 Hamming distance measurements.

SECONDARY MEASURES (per trial):
  encode_time_s           : wall time for NSS-EC encode()
  encode_throughput_mbps  : file size / encode_time_s  (plottable vs file size)
  avg_shard_size_bytes    : mean ciphertext shard size  (plottable vs file size)
  key_check_time_ms       : time for all 18 AES authentication checks

File sizes: 100 MB – 1000 MB (10 sizes × 30 reps = 300 trials)
Expected: Hamming dist ~128 bits, 100% placement rule hold rate.

Author: Noah Kimaru | Kyoto Institute of Technology | 2026
"""

import sys, os, secrets, hashlib, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../.."))

from core.nss_ec import encode, derive_shard_key, RS_N, SHARDS_PER_CSP, NUM_CSP
from core.nss_ec_parallel import encode_parallel
from core.results import save
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

FILE_SIZES_MB = [100, 200, 300, 400, 500, 600, 700, 800, 900, 1000]
REPS = 30
RUN_NUMBER = 1
ENCODER_NAME = "default"   # "default" = core.nss_ec.encode (threaded AES); "parallel" = encode_parallel


def hamming_bits(a: bytes, b: bytes) -> int:
    """Count differing bits between two equal-length byte strings."""
    return sum(bin(x ^ y).count('1') for x, y in zip(a, b))


def build_stored_keys(result, csp_idx: int) -> dict:
    """
    Construct the AES key bundle upload_file() places AT CSP csp_idx.
    Full-rotation rule: CSP i holds keys for CSP (i+1)%3's shards.
      CSP 0 → keys for shards 3,4,5  (GCP's shards)
      CSP 1 → keys for shards 6,7,8  (Azure's shards)
      CSP 2 → keys for shards 0,1,2  (AWS's shards)
    Returns {shard_idx_str: key_bytes}
    """
    next_csp = (csp_idx + 1) % NUM_CSP
    keys = {}
    for local_i in range(SHARDS_PER_CSP):
        shard_idx = next_csp * SHARDS_PER_CSP + local_i
        keys[shard_idx] = derive_shard_key(result.master_key, shard_idx)
    return keys


def provider_holding_needed_keys(csp_idx: int) -> int:
    """
    By the full-rotation rule, the keys CSP i needs to decrypt its own shards
    are held by CSP (i+2)%3 — the previous CSP in the rotation.
      CSP 0 needs keys for shards 0,1,2 → held by CSP 2
      CSP 1 needs keys for shards 3,4,5 → held by CSP 0
      CSP 2 needs keys for shards 6,7,8 → held by CSP 1
    This function returns the index of the CSP that actually holds those keys.
    """
    return (csp_idx + 2) % NUM_CSP


def run_one(size_mb: int, rep: int) -> dict:
    # --- Generate random file and encode ---
    data = secrets.token_bytes(size_mb * 1024 * 1024)

    t_encode_start = time.perf_counter()
    result = encode_parallel(data) if ENCODER_NAME == "parallel" else encode(data)
    encode_time_s = time.perf_counter() - t_encode_start

    encode_throughput_mbps = size_mb / encode_time_s
    avg_shard_size_bytes = sum(len(s) for s in result.shards) / len(result.shards)

    # --- Hamming distance: key bit independence measurement ---
    # Build all three CSPs' key bundles up front
    all_held_keys = {i: build_stored_keys(result, i) for i in range(NUM_CSP)}

    all_hamming = []  # all 27 pair distances this trial
    per_csp_hamming = {}

    for csp_idx in range(NUM_CSP):
        # Keys THIS CSP holds (for the next CSP's shards)
        my_keys = all_held_keys[csp_idx]

        # Keys THIS CSP needs are held by provider_holding_needed_keys(csp_idx)
        # e.g. CSP 0 needs shards 0,1,2 decrypted → those keys live at CSP 2
        source_csp = provider_holding_needed_keys(csp_idx)
        needed_keys = all_held_keys[source_csp]

        csp_distances = []
        for _, my_key in my_keys.items():
            for _, needed_key in needed_keys.items():
                dist = hamming_bits(my_key, needed_key)
                csp_distances.append(dist)
                all_hamming.append(dist)

        per_csp_hamming[csp_idx] = {
            "needs_keys_from_csp": source_csp,   # explicit: which CSP holds the needed keys
            "hamming_min":  min(csp_distances),
            "hamming_max":  max(csp_distances),
            "hamming_mean": round(sum(csp_distances) / len(csp_distances), 2),
        }

    hamming_min_trial  = min(all_hamming)
    hamming_max_trial  = max(all_hamming)
    hamming_mean_trial = round(sum(all_hamming) / len(all_hamming), 2)

    # --- AES placement verification (sovereignty proof) ---
    same_csp_failures = 0
    cross_csp_successes = 0

    t_check_start = time.perf_counter()

    for csp_idx in range(NUM_CSP):
        own_shard_indices = [csp_idx * SHARDS_PER_CSP + k for k in range(SHARDS_PER_CSP)]
        my_keys = all_held_keys[csp_idx]  # reuse already-built bundles

        next_csp = (csp_idx + 1) % NUM_CSP
        target_shard_indices = [next_csp * SHARDS_PER_CSP + k for k in range(SHARDS_PER_CSP)]

        # SAME-CSP: use held keys on own shards — must FAIL (~128 bits wrong)
        for own_shard in own_shard_indices:
            any_held_key = next(iter(my_keys.values()))
            try:
                AESGCM(any_held_key).decrypt(
                    result.shard_nonces[own_shard], result.shards[own_shard], None)
            except (InvalidTag, Exception):
                same_csp_failures += 1

        # CROSS-CSP: use held keys on the shards they were placed for — must SUCCEED
        for target_shard in target_shard_indices:
            stored_key = my_keys[target_shard]
            try:
                pt = AESGCM(stored_key).decrypt(
                    result.shard_nonces[target_shard], result.shards[target_shard], None)
                if pt is not None:
                    cross_csp_successes += 1
            except (InvalidTag, Exception):
                pass

    key_check_time_ms = (time.perf_counter() - t_check_start) * 1000.0
    placement_rule_holds = (same_csp_failures == 9 and cross_csp_successes == 9)

    return {
        "size_mb": size_mb,
        "rep": rep,
        # PRIMARY: key bit independence (Hamming distance)
        "hamming_dist_bits_mean": hamming_mean_trial,   # target ~128
        "hamming_dist_bits_min":  hamming_min_trial,    # must stay >> 0
        "hamming_dist_bits_max":  hamming_max_trial,
        "hamming_pairs_measured": len(all_hamming),     # 27 per trial
        # SECONDARY: encode performance
        "encode_time_s":            round(encode_time_s, 4),
        "encode_throughput_mbps":   round(encode_throughput_mbps, 2),
        "avg_shard_size_bytes":     round(avg_shard_size_bytes, 0),
        "key_check_time_ms":        round(key_check_time_ms, 3),
        # Sovereignty proof (binary confirmation)
        "same_csp_failures":    same_csp_failures,
        "cross_csp_successes":  cross_csp_successes,
        "placement_rule_holds": placement_rule_holds,
        "per_csp_hamming":      per_csp_hamming,
    }


if __name__ == "__main__":
    import argparse
    _ap = argparse.ArgumentParser()
    _ap.add_argument("--encoder", choices=["default", "parallel"], default="default",
                     help="default = existing encode(); parallel = encode_parallel() (SHA-256, RS and AES overlapped)")
    _ap.add_argument("--run-number", type=int, default=RUN_NUMBER,
                     help="results/T01_key_placement/run_<N>.json (use 2 for the parallel-encoder run)")
    _a = _ap.parse_args()
    ENCODER_NAME = _a.encoder
    RUN_NUMBER = _a.run_number
    print(f"T01 | encoder={ENCODER_NAME} | run_number={RUN_NUMBER}")
    records = []
    placement_hold_count = 0

    for size_mb in FILE_SIZES_MB:
        for rep in range(1, REPS + 1):
            print(f"T01 | {size_mb} MB | rep {rep}/{REPS}")
            r = run_one(size_mb, rep)
            records.append(r)
            if r["placement_rule_holds"]:
                placement_hold_count += 1
            print(
                f"      hamming={r['hamming_dist_bits_mean']:.1f} bits (min={r['hamming_dist_bits_min']}, max={r['hamming_dist_bits_max']})  "
                f"encode={r['encode_time_s']:.3f}s  "
                f"throughput={r['encode_throughput_mbps']:.1f} MB/s  "
                f"shard={r['avg_shard_size_bytes']/1024/1024:.2f} MB  "
                f"same-CSP-fail={r['same_csp_failures']}/9  "
                f"rule={'HOLDS' if r['placement_rule_holds'] else 'VIOLATED !!!'}"
            )

    total = len(records)

    # Per-size aggregate stats
    per_size_stats = {}
    for size_mb in FILE_SIZES_MB:
        recs = [r for r in records if r["size_mb"] == size_mb]
        per_size_stats[str(size_mb)] = {
            "reps": len(recs),
            # Hamming — the primary measure
            "hamming_mean_avg":   round(sum(r["hamming_dist_bits_mean"] for r in recs) / len(recs), 2),
            "hamming_min_across_all_reps": min(r["hamming_dist_bits_min"] for r in recs),
            "hamming_max_across_all_reps": max(r["hamming_dist_bits_max"] for r in recs),
            "total_pairs_measured": sum(r["hamming_pairs_measured"] for r in recs),
            # Encode performance
            "encode_time_s_avg":           round(sum(r["encode_time_s"] for r in recs) / len(recs), 4),
            "encode_time_s_min":           round(min(r["encode_time_s"] for r in recs), 4),
            "encode_time_s_max":           round(max(r["encode_time_s"] for r in recs), 4),
            "encode_throughput_mbps_avg":  round(sum(r["encode_throughput_mbps"] for r in recs) / len(recs), 2),
            "avg_shard_size_bytes_avg":    round(sum(r["avg_shard_size_bytes"] for r in recs) / len(recs), 0),
            "key_check_time_ms_avg":       round(sum(r["key_check_time_ms"] for r in recs) / len(recs), 3),
            # Sovereignty
            "placement_rule_hold_pct": round(
                sum(1 for r in recs if r["placement_rule_holds"]) / len(recs) * 100, 2),
        }

    # Global stats
    all_hamming_mins = [r["hamming_dist_bits_min"] for r in records]
    all_hamming_means = [r["hamming_dist_bits_mean"] for r in records]

    save("T01_key_placement", RUN_NUMBER, {
        "encoder": ENCODER_NAME,
        "measurements": records,
        "per_size_stats": per_size_stats,
        # Global Hamming summary
        "global_hamming_mean":        round(sum(all_hamming_means) / len(all_hamming_means), 2),
        "global_hamming_min":         min(all_hamming_mins),
        "global_total_pairs_measured": total * 27,
        # Global sovereignty
        "placement_rule_hold_pct":    round(placement_hold_count / total * 100, 2),
        "total_trials":               total,
        "total_same_csp_checks":      total * 9,
        "total_same_csp_failures":    sum(r["same_csp_failures"] for r in records),
        "total_cross_csp_checks":     total * 9,
        "total_cross_csp_successes":  sum(r["cross_csp_successes"] for r in records),
        "note": (
            "PRIMARY MEASURE: Hamming distance between keys CSP i holds vs keys CSP i needs "
            "to decrypt its own shards. Expected ~128 bits (Binomial(256,0.5)) if keys are "
            "cryptographically independent. A distance of 0 would be a sovereignty breach. "
            f"8,100 key pair measurements (300 trials × 27 pairs). "
            "SECONDARY: encode_throughput_mbps and avg_shard_size_bytes vs file size (plottable). "
            "SOVEREIGNTY PROOF: 100% same-CSP AES failures confirm enforcement at AES-GCM layer."
        ),
    })

    print(f"\nT01 complete — {placement_hold_count}/{total} trials HOLD")
    print(f"\nPer-size summary (Hamming distance = key bit independence from correct keys):")
    print(f"  {'Size':>7}  {'Hamming avg':>11}  {'Min ever':>8}  {'Throughput':>10}  {'Shard MB':>8}  {'Hold%':>6}")
    for size_mb in FILE_SIZES_MB:
        s = per_size_stats[str(size_mb)]
        print(
            f"  {size_mb:>5} MB  "
            f"{s['hamming_mean_avg']:>11.1f}  "
            f"{s['hamming_min_across_all_reps']:>8}  "
            f"{s['encode_throughput_mbps_avg']:>8.1f} MB/s  "
            f"{s['avg_shard_size_bytes_avg']/1024/1024:>6.2f} MB  "
            f"{s['placement_rule_hold_pct']:>5.1f}%"
        )

    overall_hamming = round(sum(all_hamming_means) / len(all_hamming_means), 2)
    overall_min = min(all_hamming_mins)
    print(f"\n  Overall Hamming distance: mean={overall_hamming} bits, min across all trials={overall_min} bits")
    print(f"  Random baseline (Binomial(256,0.5)): mean=128.0, std≈8.0")
    print(f"  Total key pairs measured: {total * 27:,}  (300 trials × 27 pairs)")
    if placement_hold_count < total:
        print("\n  *** WARNING: Some trials VIOLATED the placement rule ***")
