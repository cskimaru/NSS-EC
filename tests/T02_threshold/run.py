"""
T02 — Shamir Threshold Proof
Dimension: Cryptographic Sovereignty

Thesis role: T02 is the second half of the RQ1 sovereignty proof.  T01 proved
that the full-rotation key placement rule makes no CSP able to decrypt its own
shards.  T02 proves that even if that placement rule were bypassed — i.e. an
adversary holds one Shamir share — the SSS layer independently blocks
reconstruction.  Together T01 + T02 show two independent cryptographic locks
must both be broken for a sovereignty violation to occur.

Design — Threshold Isolation:
  NSS-EC has two independent thresholds:
    RS  : k_r = 6, n_r = 9  (need 6 of 9 shards)
    Shamir: k_s = 2, n_s = 3  (need 2 of 3 shares to recover master key)

  Naive k=1 test (WRONG): give 1 CSP's 3 shards → RS fails first (3 < 6),
  masking whether Shamir would have blocked independently.

  Correct isolation (THIS TEST): for k=1, provide exactly 6 shards from
  2 CSPs (RS threshold met) but only 1 Shamir share (Shamir threshold NOT met).
  If decode succeeds, it is unambiguously a Shamir breach, not an RS shortfall.

Quantitative measurements:
  1. Wrong-key Hamming distance (k=1 trials): distance between the incorrectly
     reconstructed master key and the true master key.  Expected ~128 bits
     (Binomial(256, 0.5)), matching T01's key-independence metric.
  2. Decode latency per outcome class (k=1 fail, k=2 success, k=3 success).
     The Shamir-failure path reconstructs a wrong key, fails AES-GCM tag
     verification, and has a measurably different timing profile.
  3. Error type: InvalidTag vs any other exception — confirms AES-GCM is the
     enforcement boundary, not a software guard.
  4. Per-share symmetry: wrong-key distances for shares 0, 1, 2 tested
     independently to confirm the threshold is symmetric across all shares.

Test cases (210 trials total):
  k=1 (must fail):   3 single-share combos × 30 reps  =  90 trials
  k=2 (must succeed): 3 CSP pairs          × 30 reps  =  90 trials
  k=3 (must succeed): all 3 shares         × 30 reps  =  30 trials

Success criteria:
  k=1  success rate  = 0 %    (any breach is a thesis-critical failure)
  k=2  success rate  = 100 %
  k=3  success rate  = 100 %
  k=1  Hamming mean  ≈ 128 bits  (wrong key indistinguishable from random)
  Error type         = InvalidTag in every k=1 trial

Author: Noah Kimaru | Kyoto Institute of Technology | 2026
"""

import sys, os, secrets, hashlib, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../.."))

from cryptography.exceptions import InvalidTag
from core.nss_ec import (
    encode, shamir_reconstruct_key,
    RS_K, SHAMIR_K, AES_KEY_LEN,
)
from core.results import save

# ── Parameters ────────────────────────────────────────────────────────────────
REPS         = 30         # repetitions per combination
FILE_SIZE_MB = 100        # fixed at 100 MB; threshold proof is size-independent
RUN_NUMBER   = 1

# All 3 single-share combinations for k=1 test
K1_SINGLE_SHARES = [0, 1, 2]

# All 3 two-CSP pairs for k=2 test
K2_PAIRS = [(0, 1), (0, 2), (1, 2)]


# ── Helpers ───────────────────────────────────────────────────────────────────

def _hamming_bits(a: bytes, b: bytes) -> int:
    """Bit-level Hamming distance between two equal-length byte strings."""
    return sum(bin(x ^ y).count('1') for x, y in zip(a, b))


def _shards_from_csps(result, csp_list: list[int]) -> tuple[list, list, list]:
    """
    Collect exactly RS_K shards from the specified CSPs (3 shards per CSP).
    Returns (enc_shards, shard_indices, nonces) — truncated to RS_K entries.
    """
    indices = []
    for csp in csp_list:
        indices.extend(range(csp * 3, csp * 3 + 3))
    indices = indices[:RS_K]
    return (
        [result.shards[i]      for i in indices],
        indices,
        [result.shard_nonces[i] for i in indices],
    )


def run_k1_trial(result, rep: int, share_csp: int) -> dict:
    """
    k=1 trial: RS threshold MET (6 shards), Shamir threshold NOT MET (1 share).

    The decode call will reconstruct a wrong master key from one share via
    Lagrange interpolation, derive wrong per-shard AES keys, then hit
    AES-GCM InvalidTag on the first shard decryption attempt.

    Quantitative output:
      - wrong_key_hamming_bits: distance between wrong key and true key
      - decode_latency_ms: time from shamir_reconstruct through first InvalidTag
      - error_type: should always be "InvalidTag"
    """
    # Provide 6 shards from share_csp and the next CSP — RS fully satisfied
    shard_csp_a = share_csp
    shard_csp_b = (share_csp + 1) % 3
    enc_shards, shard_indices, nonces = _shards_from_csps(result, [shard_csp_a, shard_csp_b])

    # Only 1 Shamir share — Shamir threshold NOT met
    subset_shares = [result.shamir_shares[share_csp]]

    # Reconstruct the wrong master key (Lagrange on 1 share produces f(x) ≠ f(0))
    wrong_key = shamir_reconstruct_key(subset_shares)
    wrong_key_hamming = _hamming_bits(wrong_key, result.master_key)

    # Attempt full decode (must fail at AES-GCM InvalidTag)
    t0 = time.perf_counter()
    success = False
    error_type = None
    is_invalid_tag = False
    try:
        from core.nss_ec import decode
        decode(
            enc_shards=enc_shards,
            shard_indices=shard_indices,
            nonces=nonces,
            shamir_shares=subset_shares,
            padding=result.padding,
            expected_hash=result.file_hash,
        )
        success = True
    except InvalidTag:
        error_type = "InvalidTag"
        is_invalid_tag = True
    except Exception as e:
        error_type = type(e).__name__
    decode_latency_ms = (time.perf_counter() - t0) * 1000

    return {
        "trial_type":           "k1_must_fail",
        "rep":                  rep,
        "k":                    1,
        "share_csp":            share_csp,
        "shard_csps":           [shard_csp_a, shard_csp_b],
        "rs_threshold_met":     True,
        "shamir_threshold_met": False,
        "success":              success,           # expected: False
        "error_type":           error_type,        # expected: "InvalidTag"
        "is_invalid_tag":       is_invalid_tag,    # expected: True
        "wrong_key_hamming_bits": wrong_key_hamming,  # expected: ~128
        "decode_latency_ms":    round(decode_latency_ms, 3),
    }


def run_k2_trial(result, rep: int, pair: tuple[int, int]) -> dict:
    """
    k=2 trial: RS threshold MET, Shamir threshold MET (2 matching shares).
    Must always succeed with correct data reconstruction.
    """
    enc_shards, shard_indices, nonces = _shards_from_csps(result, list(pair))
    subset_shares = [result.shamir_shares[i] for i in pair]
    orig_hash = result.file_hash

    t0 = time.perf_counter()
    success = False
    hash_match = False
    error_type = None
    try:
        from core.nss_ec import decode
        recovered = decode(
            enc_shards=enc_shards,
            shard_indices=shard_indices,
            nonces=nonces,
            shamir_shares=subset_shares,
            padding=result.padding,
            expected_hash=orig_hash,
        )
        success = True
        hash_match = hashlib.sha256(recovered).hexdigest() == orig_hash
    except Exception as e:
        error_type = type(e).__name__
    decode_latency_ms = (time.perf_counter() - t0) * 1000

    return {
        "trial_type":           "k2_must_succeed",
        "rep":                  rep,
        "k":                    2,
        "csp_pair":             list(pair),
        "rs_threshold_met":     True,
        "shamir_threshold_met": True,
        "success":              success,       # expected: True
        "hash_match":           hash_match,    # expected: True
        "error_type":           error_type,    # expected: None
        "decode_latency_ms":    round(decode_latency_ms, 3),
    }


def run_k3_trial(result, rep: int) -> dict:
    """
    k=3 trial: all 9 shards, all 3 Shamir shares.
    Baseline — must always succeed.
    """
    enc_shards, shard_indices, nonces = _shards_from_csps(result, [0, 1, 2])
    subset_shares = result.shamir_shares[:]
    orig_hash = result.file_hash

    t0 = time.perf_counter()
    success = False
    hash_match = False
    error_type = None
    try:
        from core.nss_ec import decode
        recovered = decode(
            enc_shards=enc_shards,
            shard_indices=shard_indices,
            nonces=nonces,
            shamir_shares=subset_shares,
            padding=result.padding,
            expected_hash=orig_hash,
        )
        success = True
        hash_match = hashlib.sha256(recovered).hexdigest() == orig_hash
    except Exception as e:
        error_type = type(e).__name__
    decode_latency_ms = (time.perf_counter() - t0) * 1000

    return {
        "trial_type":        "k3_must_succeed",
        "rep":               rep,
        "k":                 3,
        "rs_threshold_met":  True,
        "shamir_threshold_met": True,
        "success":           success,
        "hash_match":        hash_match,
        "error_type":        error_type,
        "decode_latency_ms": round(decode_latency_ms, 3),
    }


# ── Main ──────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import math
    records = []

    # Running accumulators for live statistics
    k1_successes   = 0          # any success here = sovereignty breach
    k2_successes   = 0
    k3_successes   = 0
    k1_hammings    = []         # wrong-key Hamming distances
    k1_latencies   = []
    k2_latencies   = []
    k3_latencies   = []
    k1_error_types = {}         # count by error type name

    print(f"T02 Shamir Threshold Proof — {REPS} reps × {FILE_SIZE_MB} MB")
    print(f"{'Rep':>4}  {'k=1 breach':>10}  {'k=2 ok':>8}  {'k=3 ok':>8}  "
          f"{'Ham mean':>8}  {'Ham min':>7}  Status")
    print("-" * 68)

    for rep in range(1, REPS + 1):
        # Generate fresh random data and encode once per rep
        data = secrets.token_bytes(FILE_SIZE_MB * 1024 * 1024)
        result = encode(data)

        # ── k=1 trials: 3 single-share combinations ───────────────────────
        for share_csp in K1_SINGLE_SHARES:
            r = run_k1_trial(result, rep, share_csp)
            records.append(r)
            if r["success"]:
                k1_successes += 1
            k1_hammings.append(r["wrong_key_hamming_bits"])
            k1_latencies.append(r["decode_latency_ms"])
            et = r["error_type"] or "none"
            k1_error_types[et] = k1_error_types.get(et, 0) + 1

        # ── k=2 trials: 3 CSP pairs ───────────────────────────────────────
        for pair in K2_PAIRS:
            r = run_k2_trial(result, rep, pair)
            records.append(r)
            if r["success"]:
                k2_successes += 1
            k2_latencies.append(r["decode_latency_ms"])

        # ── k=3 trial: all shares ─────────────────────────────────────────
        r = run_k3_trial(result, rep)
        records.append(r)
        if r["success"]:
            k3_successes += 1
        k3_latencies.append(r["decode_latency_ms"])

        # Per-rep progress line
        ham_mean = sum(k1_hammings) / len(k1_hammings)
        ham_min  = min(k1_hammings)
        status   = "PASS" if k1_successes == 0 else "*** SOVEREIGNTY BREACH ***"
        print(f"{rep:>4}  {k1_successes:>10}  "
              f"{k2_successes:>4}/{rep*3:<3}  "
              f"{k3_successes:>4}/{rep:<3}  "
              f"{ham_mean:>8.2f}  {ham_min:>7}  {status}")

    # ── Aggregate statistics ──────────────────────────────────────────────────
    total_k1 = REPS * 3
    total_k2 = REPS * 3
    total_k3 = REPS

    def _stats(vals: list[float]) -> dict:
        n   = len(vals)
        mu  = sum(vals) / n
        var = sum((x - mu) ** 2 for x in vals) / n
        return {
            "n":    n,
            "mean": round(mu, 4),
            "std":  round(var ** 0.5, 4),
            "min":  round(min(vals), 4),
            "max":  round(max(vals), 4),
        }

    # Per-share Hamming breakdown (k=1 trials only)
    per_share_hammings: dict[int, list[int]] = {0: [], 1: [], 2: []}
    for r in records:
        if r["trial_type"] == "k1_must_fail":
            per_share_hammings[r["share_csp"]].append(r["wrong_key_hamming_bits"])

    per_share_stats = {
        f"share_{s}": _stats(per_share_hammings[s])
        for s in [0, 1, 2]
    }

    hamming_stats   = _stats(k1_hammings)
    k1_latency_stats = _stats(k1_latencies)
    k2_latency_stats = _stats(k2_latencies)
    k3_latency_stats = _stats(k3_latencies)

    # Save full result record
    save("T02_threshold", RUN_NUMBER, {
        "measurements":          records,
        "total_trials":          len(records),
        "total_k1":              total_k1,
        "total_k2":              total_k2,
        "total_k3":              total_k3,

        # Pass/fail summary
        "k1_success_count":      k1_successes,
        "k1_success_rate_pct":   round(k1_successes / total_k1 * 100, 4),
        "k2_success_count":      k2_successes,
        "k2_success_rate_pct":   round(k2_successes / total_k2 * 100, 4),
        "k3_success_count":      k3_successes,
        "k3_success_rate_pct":   round(k3_successes / total_k3 * 100, 4),

        # Quantitative: wrong-key Hamming distance (k=1 trials)
        "k1_wrong_key_hamming":  hamming_stats,
        "k1_hamming_theoretical_mean": 128.0,
        "k1_hamming_theoretical_std":  round((256 * 0.5 * 0.5) ** 0.5, 4),  # 8.0
        "k1_per_share_hamming":  per_share_stats,

        # Quantitative: decode latency by outcome class
        "k1_decode_latency_ms":  k1_latency_stats,
        "k2_decode_latency_ms":  k2_latency_stats,
        "k3_decode_latency_ms":  k3_latency_stats,

        # Error type breakdown (k=1)
        "k1_error_types":        k1_error_types,

        "methodology_note": (
            "k=1 test provides exactly 6 shards (RS k=6 threshold met) from 2 CSPs "
            "but only 1 Shamir share.  RS can proceed IF the master key is correctly "
            "reconstructed, but Lagrange interpolation on 1 share returns f(x1) != f(0). "
            "The wrong master key causes AES-GCM InvalidTag on first shard decryption. "
            "Failure is unambiguously at the Shamir layer, not the RS layer."
        ),
    })

    # ── Final summary ─────────────────────────────────────────────────────────
    print()
    print("=" * 68)
    print("T02 Shamir Threshold Proof — Final Results")
    print("=" * 68)
    print(f"k=1 (must fail):    {k1_successes}/{total_k1} succeeded  "
          f"→ {'PASS' if k1_successes == 0 else 'SOVEREIGNTY BREACH'}")
    print(f"k=2 (must succeed): {k2_successes}/{total_k2} succeeded  "
          f"→ {'PASS' if k2_successes == total_k2 else 'FAIL'}")
    print(f"k=3 (must succeed): {k3_successes}/{total_k3} succeeded  "
          f"→ {'PASS' if k3_successes == total_k3 else 'FAIL'}")
    print()
    print("Quantitative — Wrong-key Hamming distance (k=1 trials):")
    print(f"  Mean:        {hamming_stats['mean']:.2f} bits  "
          f"(theoretical 128.00 bits)")
    print(f"  Std:         {hamming_stats['std']:.2f} bits  "
          f"(theoretical 8.00 bits)")
    print(f"  Min:         {hamming_stats['min']:.0f} bits")
    print(f"  Max:         {hamming_stats['max']:.0f} bits")
    print()
    print("Per-share Hamming symmetry (k=1):")
    for s, st in per_share_stats.items():
        print(f"  {s}: mean={st['mean']:.2f}  std={st['std']:.2f}  "
              f"min={st['min']:.0f}  max={st['max']:.0f}")
    print()
    print("Decode latency by outcome class (ms):")
    print(f"  k=1 fail:     mean={k1_latency_stats['mean']:.3f}  "
          f"std={k1_latency_stats['std']:.3f}  "
          f"min={k1_latency_stats['min']:.3f}  "
          f"max={k1_latency_stats['max']:.3f}")
    print(f"  k=2 success:  mean={k2_latency_stats['mean']:.3f}  "
          f"std={k2_latency_stats['std']:.3f}  "
          f"min={k2_latency_stats['min']:.3f}  "
          f"max={k2_latency_stats['max']:.3f}")
    print(f"  k=3 success:  mean={k3_latency_stats['mean']:.3f}  "
          f"std={k3_latency_stats['std']:.3f}  "
          f"min={k3_latency_stats['min']:.3f}  "
          f"max={k3_latency_stats['max']:.3f}")
    print()
    print("k=1 error type breakdown:")
    for et, cnt in sorted(k1_error_types.items()):
        pct = cnt / total_k1 * 100
        print(f"  {et}: {cnt}/{total_k1} ({pct:.1f}%)")
    if k1_successes > 0:
        print()
        print("  *** CRITICAL: Shamir k=1 succeeded — SOVEREIGNTY BREACH ***")
        print("  *** Check SHAMIR_K constant and shamir_reconstruct_key()  ***")
