"""
T07 — Shamir Threshold Proof
Dimension: Cryptographic Sovereignty

Target: Prove k=2 threshold: any 2 shares reconstruct master key; any 1 share fails.

CRITICAL DESIGN NOTE — Isolating Shamir threshold from RS threshold:
  The NSS-EC system has two thresholds:
    - Shamir: k_s=2, n_s=3 (need 2 of 3 Shamir shares)
    - Reed-Solomon: k_r=6, n_r=9 (need 6 of 9 shards)
  A naive k=1 test using 1 CSP provides only 3 shards (< k_r=6), so RS decode
  fails first — masking whether the Shamir layer is independently enforcing its
  threshold. This conflates two distinct security properties.

  Correct isolation approach for k=1:
    Supply 6 shards (from 2 CSPs → RS threshold met) but only 1 Shamir share.
    Now RS can decode IF the master key is reconstructed, but Shamir fails
    because only 1 of 2 required shares is present.
    The failure is unambiguously at the Shamir layer.

Test cases:
  k=1 (must fail):
    For each of 3 possible single-share combinations:
      - Provide 6 shards (from CSP[csp] and CSP[(csp+1)%3]) → RS threshold met
      - Provide only 1 Shamir share (from CSP[csp]) → Shamir threshold NOT met
      - decode() must fail (Shamir reconstruction returns wrong key → AES InvalidTag)
    3 × 30 reps = 90 trials

  k=2 (must succeed):
    For each of 3 CSP pairs:
      - Provide 6 shards (from the 2 CSPs in the pair) → RS threshold met
      - Provide 2 Shamir shares → Shamir threshold met
    3 × 30 reps = 90 trials

  k=3 (must succeed):
    - All 9 shards, all 3 shares
    - 30 reps

Expected: 0% one-share success, 100% two-share success, 100% three-share success.

Author: Noah Kimaru | Kyoto Institute of Technology | 2026
"""

import sys, os, secrets, hashlib
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../.."))

from core.nss_ec import encode, decode
from core.results import save

REPS = 30
FILE_SIZE_MB = 100
RUN_NUMBER = 1

PAIRS = [(0, 1), (0, 2), (1, 2)]


def run_case(csp_for_shards: list[int], csp_for_shares: list[int], result, data: bytes) -> dict:
    """
    Attempt reconstruction using shards from csp_for_shards and
    Shamir shares from csp_for_shares.

    This design separates the two thresholds:
      - RS threshold: set by the shard CSPs (need enough to get 6 shards)
      - Shamir threshold: set by the share CSPs (need >= 2 shares)

    For k=1 tests: csp_for_shards has 2 entries (6 shards → RS met)
                   csp_for_shares has 1 entry  (1 share  → Shamir NOT met)
    For k=2 tests: both have 2 matching entries (RS met + Shamir met)
    For k=3 tests: both have 3 matching entries (RS + Shamir met)
    """
    subset_shares = [result.shamir_shares[i] for i in csp_for_shares]

    # Collect shards from specified CSPs (3 shards per CSP)
    shard_indices = []
    for csp in csp_for_shards:
        shard_indices.extend(range(csp * 3, csp * 3 + 3))
    shard_indices = shard_indices[:6]  # RS k=6 exactly

    enc_shards = [result.shards[i] for i in shard_indices]
    nonces = [result.shard_nonces[i] for i in shard_indices]
    orig_hash = hashlib.sha256(data).hexdigest()

    try:
        recovered = decode(
            enc_shards=enc_shards,
            shard_indices=shard_indices,
            nonces=nonces,
            shamir_shares=subset_shares,
            padding=result.padding,
            expected_hash=orig_hash,
        )
        return {
            "success": True,
            "hash_match": hashlib.sha256(recovered).hexdigest() == orig_hash,
            "error": None,
        }
    except Exception as e:
        return {"success": False, "hash_match": False, "error": type(e).__name__}


if __name__ == "__main__":
    records = []
    summary = {"k1_success": 0, "k2_success": 0, "k3_success": 0}

    for rep in range(1, REPS + 1):
        data = secrets.token_bytes(FILE_SIZE_MB * 1024 * 1024)
        result = encode(data)

        # k=1 (must fail) — 6 shards from 2 CSPs, but only 1 Shamir share
        # This properly isolates Shamir threshold: RS CAN proceed but Shamir fails
        for csp in range(3):
            csp_a = csp
            csp_b = (csp + 1) % 3   # second CSP provides shards to meet RS k=6
            r = run_case(
                csp_for_shards=[csp_a, csp_b],   # 6 shards — RS threshold MET
                csp_for_shares=[csp],              # 1 share  — Shamir threshold NOT MET
                result=result, data=data,
            )
            records.append({
                "rep": rep, "k": 1,
                "shard_csps": [csp_a, csp_b],
                "share_csp": csp,
                "rs_threshold_met": True,     # always True here — 6 shards provided
                "shamir_threshold_met": False, # always False — only 1 share
                **r,
            })
            if r["success"]:
                summary["k1_success"] += 1

        # k=2 (must succeed) — 6 shards + 2 matching shares
        for pair in PAIRS:
            r = run_case(
                csp_for_shards=list(pair),
                csp_for_shares=list(pair),
                result=result, data=data,
            )
            records.append({
                "rep": rep, "k": 2,
                "shard_csps": list(pair),
                "share_csps": list(pair),
                **r,
            })
            if r["success"]:
                summary["k2_success"] += 1

        # k=3 (must succeed) — all shards + all shares
        r = run_case(
            csp_for_shards=[0, 1, 2],
            csp_for_shares=[0, 1, 2],
            result=result, data=data,
        )
        records.append({
            "rep": rep, "k": 3,
            "shard_csps": [0, 1, 2],
            "share_csps": [0, 1, 2],
            **r,
        })
        if r["success"]:
            summary["k3_success"] += 1

        # Quick per-rep status print
        k1_ok = (summary["k1_success"] == 0)
        k2_ok = (summary["k2_success"] == rep * 3)
        k3_ok = (summary["k3_success"] == rep)
        print(f"T07 | rep {rep}/{REPS}  "
              f"k1_breach={summary['k1_success']}(want 0)  "
              f"k2_ok={summary['k2_success']}/{rep*3}  "
              f"k3_ok={summary['k3_success']}/{rep}  "
              f"{'ALL-PASS' if k1_ok and k2_ok and k3_ok else 'FAIL!'}")

    total_k1 = REPS * 3
    total_k2 = REPS * 3
    total_k3 = REPS
    save("T07_threshold", RUN_NUMBER, {
        "measurements": records,
        "k1_success_rate_pct": round(summary["k1_success"] / total_k1 * 100, 2),
        "k2_success_rate_pct": round(summary["k2_success"] / total_k2 * 100, 2),
        "k3_success_rate_pct": round(summary["k3_success"] / total_k3 * 100, 2),
        "methodology_note": (
            "k=1 test provides 6 shards (RS threshold met) but only 1 Shamir share. "
            "Failure is unambiguously at the Shamir layer, not RS. "
            "This isolates the two thresholds as independent security properties."
        ),
    })
    print(f"\nT07 complete")
    print(f"  k=1 (must fail):    {summary['k1_success']}/{total_k1} succeeded — "
          f"PASS: {summary['k1_success'] == 0}")
    print(f"  k=2 (must succeed): {summary['k2_success']}/{total_k2} succeeded — "
          f"PASS: {summary['k2_success'] == total_k2}")
    print(f"  k=3 (must succeed): {summary['k3_success']}/{total_k3} succeeded — "
          f"PASS: {summary['k3_success'] == total_k3}")
    if summary["k1_success"] > 0:
        print("  *** WARNING: Shamir k=1 succeeded — SOVEREIGNTY BREACH ***")
