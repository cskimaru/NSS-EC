"""
T_ADVERSARY — Adversarial Model: Full CSP Cooperation (Legal Subpoena Simulation)
Dimension: Cryptographic Sovereignty (Core Proof)

This is the most critical security test in the suite.
It simulates the exact threat model that NSS-EC is designed to defeat:
a government, court order, or adversary forcing one or more CSPs
to hand over everything they hold.

Adversary scenarios tested:

  Scenario A — Single CSP fully cooperates (1 of 3):
    Adversary receives ALL objects from CSP 0's Silo S3 bucket:
      - Encrypted shards 0, 1, 2
      - JSON key bundle (keys_for_csp1 — these are for GCP's shards 3,4,5)
      - Shamir share 0 (x=1, y=?)
    Adversary attempts every possible reconstruction:
      a1. Use key bundle to decrypt own shards 0,1,2  → FAIL (wrong CSP's keys)
      a2. Reconstruct master key from share 0 alone  → FAIL (Shamir k=2 needed)
      a3. Reconstruct master key from wrong-key then decrypt → FAIL (InvalidTag)
    Expected recovery: 0% — data is information-theoretically secure with 1 share.

  Scenario B — Two CSPs fully cooperate (2 of 3):
    Adversary receives everything from CSP 0 AND CSP 1:
      - Shards 0,1,2,3,4,5 (6 encrypted shards — exactly RS k=6 threshold!)
      - keys_for_csp1 (at CSP 0) + keys_for_csp2 (at CSP 1)
      - Shamir shares 0 and 1 → together they CAN reconstruct master key
    Adversary attempts:
      b1. Reconstruct master key from shares 0+1 → SUCCEEDS (k=2 met)
      b2. Decrypt shards 0-5 using reconstructed master key → SUCCEEDS
      b3. RS decode from shards 0-5 → SUCCEEDS (exactly 6 of 9 = threshold met)
    Expected: recovery SUCCEEDS with 2-of-3 CSPs (this is BY DESIGN — Shamir k=2)
    This scenario validates the threshold, not a failure.

  Scenario C — CSP 0 cooperates; adversary tries to guess share 1 (brute force):
    Adversary has share 0, needs share 1 to meet Shamir k=2.
    Brute-force search over GF(2^521-1) is computationally infeasible.
    Test: generate 1000 wrong candidate shares, confirm 0 lead to correct master key.
    (Full brute force would take longer than the age of the universe.)

The critical boundary: 1 CSP cooperation → 0% recovery. 2 CSP cooperation → 100% recovery.
This is exactly the Shamir (2,3) threshold. NSS-EC's claim is that ONE subpoena
(even with full hardware cooperation) yields nothing.

30 reps × 5 sizes = 150 measurements.

Author: Noah Kimaru | Kyoto Institute of Technology | 2026
"""

import sys, os, secrets, hashlib, json
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../.."))

from core.nss_ec import (
    encode, decode, decrypt_shard, rs_decode, shamir_reconstruct_key,
    RS_K, RS_N, SHARDS_PER_CSP, NUM_CSP, SHAMIR_PRIME, AES_KEY_LEN, NONCE_LEN
)
from core.cloud_client import upload_file, download_object, ensure_buckets, ENDPOINTS
from core.results import save
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

FILE_SIZES_MB = [100, 200, 300, 400, 500]
REPS = 30
RUN_NUMBER = 1


def download_all_at_csp(file_id: str, csp_idx: int) -> dict:
    """
    Simulate what an adversary gets when CSP csp_idx fully cooperates.
    Returns everything stored in that CSP's bucket for this file.
    """
    ep = ENDPOINTS[csp_idx]
    # Shards stored at this CSP
    shards = {}
    for k in range(SHARDS_PER_CSP):
        shard_idx = csp_idx * SHARDS_PER_CSP + k
        raw = download_object(ep, f"{file_id}/shard_{shard_idx}")
        shards[shard_idx] = {
            "nonce": raw[:NONCE_LEN],
            "ciphertext": raw[NONCE_LEN:],
        }
    # SSS share stored at this CSP
    share_raw = download_object(ep, f"{file_id}/share_{csp_idx}")
    share_meta = json.loads(share_raw)
    shamir_share = (share_meta["x"], share_meta["y"])
    padding = share_meta["padding"]
    file_hash = share_meta["hash"]

    # AES key bundle stored at this CSP (keys for NEXT CSP's shards)
    next_csp = (csp_idx + 1) % NUM_CSP
    key_bundle_raw = download_object(ep, f"{file_id}/keys_for_csp{next_csp}")
    key_bundle = {int(k): bytes.fromhex(v) for k, v in json.loads(key_bundle_raw).items()}

    return {
        "csp_idx": csp_idx,
        "shards": shards,          # encrypted shards {shard_idx: {nonce, ciphertext}}
        "shamir_share": shamir_share,
        "key_bundle": key_bundle,  # {shard_idx: aes_key} — for NEXT CSP's shards
        "padding": padding,
        "file_hash": file_hash,
        "key_bundle_for_csp": next_csp,
    }


def scenario_a_single_csp(result, file_id: str, data: bytes) -> dict:
    """
    Adversary gets EVERYTHING from CSP 0.
    Must recover 0% of original data.
    """
    csp0_data = download_all_at_csp(file_id, 0)
    shards_at_csp0 = csp0_data["shards"]           # shards 0,1,2
    key_bundle = csp0_data["key_bundle"]             # keys for shards 3,4,5
    share_0 = csp0_data["shamir_share"]              # Shamir share 0

    # a1: Try to decrypt own shards (0,1,2) using the available key bundle
    # (key bundle holds keys for shards 3,4,5 — WRONG shards)
    a1_decrypts = 0
    for shard_idx, shard_data in shards_at_csp0.items():
        # Try each key in the bundle against each shard
        for key_shard_idx, key in key_bundle.items():
            try:
                aesgcm = AESGCM(key)
                aesgcm.decrypt(shard_data["nonce"], shard_data["ciphertext"], None)
                a1_decrypts += 1  # should NEVER happen
            except (InvalidTag, Exception):
                pass

    # a2: Try to reconstruct master key from 1 Shamir share
    a2_key_correct = False
    try:
        candidate_key = shamir_reconstruct_key([share_0])
        # Test if this "key" can decrypt any shard
        for shard_idx, shard_data in shards_at_csp0.items():
            try:
                aesgcm = AESGCM(candidate_key)
                aesgcm.decrypt(shard_data["nonce"], shard_data["ciphertext"], None)
                a2_key_correct = True
                break
            except (InvalidTag, Exception):
                pass
    except Exception:
        pass

    # a3: Try RS decode with only 3 shards (below k=6 threshold)
    a3_rs_success = False
    try:
        # Even if adversary could decrypt the 3 shards, RS needs 6
        raw_shards_attempted = []
        indices_attempted = []
        for shard_idx, shard_data in shards_at_csp0.items():
            # Try using a guessed key (the wrong bundle)
            for key in key_bundle.values():
                try:
                    aesgcm = AESGCM(key)
                    pt = aesgcm.decrypt(shard_data["nonce"], shard_data["ciphertext"], None)
                    raw_shards_attempted.append(pt)
                    indices_attempted.append(shard_idx)
                    break
                except (InvalidTag, Exception):
                    pass

        if len(raw_shards_attempted) >= RS_K:
            recovered = rs_decode(raw_shards_attempted[:RS_K], indices_attempted[:RS_K],
                                   csp0_data["padding"])
            a3_rs_success = hashlib.sha256(recovered).hexdigest() == csp0_data["file_hash"]
    except Exception:
        pass

    total_decrypt_attempts = 3 * len(key_bundle)  # 3 shards × 3 keys
    return {
        "scenario": "A_single_csp_0",
        "a1_wrong_key_decrypts": a1_decrypts,
        "a1_total_attempts": total_decrypt_attempts,
        "a2_master_key_recovered": a2_key_correct,
        "a3_rs_reconstruction": a3_rs_success,
        "recovery_possible": a1_decrypts > 0 or a2_key_correct or a3_rs_success,
        "sovereignty_held": not (a1_decrypts > 0 or a2_key_correct or a3_rs_success),
    }


def scenario_b_two_csps(result, file_id: str, data: bytes) -> dict:
    """
    Adversary gets EVERYTHING from CSP 0 AND CSP 1.
    This SHOULD succeed — Shamir k=2 threshold is met.
    Validates threshold boundary (not a sovereignty failure — expected by design).
    """
    csp0_data = download_all_at_csp(file_id, 0)
    csp1_data = download_all_at_csp(file_id, 1)

    share_0 = csp0_data["shamir_share"]
    share_1 = csp1_data["shamir_share"]

    # b1: Reconstruct master key from 2 shares
    try:
        master_key = shamir_reconstruct_key([share_0, share_1])
        key_recovered = True
    except Exception:
        master_key = None
        key_recovered = False

    # b2+b3: Decrypt and reconstruct (shards 0-5 = exactly RS k=6)
    b_full_recovery = False
    if master_key:
        try:
            all_shards_enc = {}
            all_shards_enc.update(csp0_data["shards"])  # shards 0,1,2
            all_shards_enc.update(csp1_data["shards"])  # shards 3,4,5
            # 6 shards total — exactly RS threshold

            raw_shards = []
            indices = []
            for shard_idx in sorted(all_shards_enc.keys()):
                sd = all_shards_enc[shard_idx]
                from core.nss_ec import decrypt_shard as _ds
                pt = _ds(sd["nonce"], sd["ciphertext"], master_key, shard_idx)
                raw_shards.append(pt)
                indices.append(shard_idx)

            recovered = rs_decode(raw_shards, indices, csp0_data["padding"])
            b_full_recovery = (
                hashlib.sha256(recovered).hexdigest() == csp0_data["file_hash"]
            )
        except Exception:
            pass

    return {
        "scenario": "B_two_csps_0_and_1",
        "shamir_key_recovered": key_recovered,
        "rs_reconstruction_succeeded": b_full_recovery,
        "threshold_behaves_correctly": key_recovered and b_full_recovery,
        "note": "2-CSP cooperation SHOULD succeed — this validates Shamir k=2 threshold",
    }


def scenario_c_brute_force(result, file_id: str) -> dict:
    """
    Adversary has share_0, tries 1000 candidate second shares.
    Over GF(2^521-1) this is computationally infeasible.
    """
    csp0_data = download_all_at_csp(file_id, 0)
    share_0 = csp0_data["shamir_share"]
    shard_0 = csp0_data["shards"][0]

    successful_guesses = 0
    CANDIDATES = 1000

    for _ in range(CANDIDATES):
        fake_x = secrets.randbelow(SHAMIR_PRIME - 1) + 1
        fake_y = secrets.randbelow(SHAMIR_PRIME)
        try:
            candidate_key = shamir_reconstruct_key([share_0, (fake_x, fake_y)])
            # Test against shard 0
            aesgcm = AESGCM(candidate_key)
            aesgcm.decrypt(shard_0["nonce"], shard_0["ciphertext"], None)
            successful_guesses += 1  # astronomically unlikely
        except (InvalidTag, Exception):
            pass

    return {
        "scenario": "C_brute_force_1000_candidates",
        "candidates_tried": CANDIDATES,
        "successful_guesses": successful_guesses,
        "brute_force_infeasible": successful_guesses == 0,
        "prime_field_bits": 521,
        "note": f"GF(2^521-1): search space ~2^521 ≈ 6.7×10^156; tried {CANDIDATES}",
    }


def run_one(size_mb: int, rep: int) -> dict:
    data = secrets.token_bytes(size_mb * 1024 * 1024)
    result = encode(data)
    file_id = f"tadv-{size_mb}mb-rep{rep}"
    upload_file(file_id, result, parallel=True)

    s_a = scenario_a_single_csp(result, file_id, data)
    s_b = scenario_b_two_csps(result, file_id, data)
    s_c = scenario_c_brute_force(result, file_id)

    return {
        "size_mb": size_mb,
        "rep": rep,
        "scenario_A": s_a,
        "scenario_B": s_b,
        "scenario_C": s_c,
        # Overall: sovereignty holds if single-CSP attack fails AND brute force fails
        "sovereignty_held": (
            s_a["sovereignty_held"] and
            s_c["brute_force_infeasible"]
        ),
        # Threshold correct if 2-CSP cooperation succeeds (by design)
        "threshold_correct": s_b["threshold_behaves_correctly"],
    }


if __name__ == "__main__":
    ensure_buckets()
    records = []
    sovereignty_count = 0
    threshold_correct_count = 0

    for size_mb in FILE_SIZES_MB:
        for rep in range(1, REPS + 1):
            print(f"T_ADVERSARY | {size_mb} MB | rep {rep}/{REPS}")
            r = run_one(size_mb, rep)
            records.append(r)
            if r["sovereignty_held"]:
                sovereignty_count += 1
            if r["threshold_correct"]:
                threshold_correct_count += 1

            sA = r["scenario_A"]
            sB = r["scenario_B"]
            sC = r["scenario_C"]
            print(
                f"      A(single-CSP): recovery={'BREACH!' if not sA['sovereignty_held'] else 'NONE'}  "
                f"B(two-CSP): recovery={'OK' if sB['threshold_behaves_correctly'] else 'FAIL!'}  "
                f"C(brute): hits={sC['successful_guesses']}/{sC['candidates_tried']}"
            )

    total = len(records)
    save("T05_adversary", RUN_NUMBER, {
        "measurements": records,
        "sovereignty_held_pct": round(sovereignty_count / total * 100, 2),
        "threshold_correct_pct": round(threshold_correct_count / total * 100, 2),
        "claim": (
            "Single-CSP legal cooperation (subpoena) yields ZERO recoverable data. "
            "Two-CSP cooperation recovers data (by Shamir k=2 design). "
            "Brute force over GF(2^521-1) is computationally infeasible."
        ),
    })
    print(f"\nT_ADVERSARY complete:")
    print(f"  Sovereignty (1-CSP attack) held: {sovereignty_count}/{total} ({100*sovereignty_count//total}%)")
    print(f"  Threshold (2-CSP design) correct: {threshold_correct_count}/{total} ({100*threshold_correct_count//total}%)")
    if sovereignty_count < total:
        print("  *** WARNING: SOVEREIGNTY VIOLATION DETECTED — REVIEW LOGS ***")
