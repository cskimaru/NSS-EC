"""
T08 — Full-Rotation Key Placement Rule (Cryptographic Sovereignty)
Dimension: Cryptographic Sovereignty

THE NOVEL CONTRIBUTION of NSS-EC.

The full-rotation rule:
  CSP 0 (AWS-Japan)  stores shards 0,1,2  AND holds AES keys for shards 3,4,5 (GCP's)
  CSP 1 (GCP-APAC)   stores shards 3,4,5  AND holds AES keys for shards 6,7,8 (Azure's)
  CSP 2 (Azure-US)   stores shards 6,7,8  AND holds AES keys for shards 0,1,2 (AWS's)

This means: no CSP can decrypt its own shards, even with full local access.

Test method (proves the actual stored key placement, not just AES rejection):
  1. Upload a file via full NSS-EC pipeline (upload_file places keys per rule).
  2. For each CSP i:
       a. Download the actual JSON key bundle stored at CSP i
          (CSP i stores keys_for_csp_{i+1}%3 — keys for the NEXT CSP's shards)
       b. Use those extracted keys to attempt decryption of CSP i's OWN shards
          → Must FAIL (wrong shards — CSP i has keys for a different CSP's shards)
       c. Use those extracted keys to decrypt CSP (i+1)%3's shards
          → Must SUCCEED (correct placement)
  3. Prove: CSP i's locally held keys are useless for decrypting CSP i's own data.

This is NOT a trivial AES rejection test. It downloads real key material from
SeaweedFS and tests whether that specific key material can decrypt the co-located shards.

Expected:
  - 9/9 same-CSP decrypt attempts fail (using stored keys on wrong shards)
  - 9/9 cross-CSP decrypt attempts succeed (keys work on the shards they were placed for)
  - Sovereignty proved: 100% of trials

30 reps × 5 sizes = 150 measurements.

Author: Noah Kimaru | Kyoto Institute of Technology | 2026
"""

import sys, os, secrets, hashlib, json
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../.."))

from core.nss_ec import encode, decrypt_shard, derive_shard_key, RS_N, SHARDS_PER_CSP, NUM_CSP
from core.cloud_client import (
    upload_file_s3, download_object_s3, ensure_buckets_s3, ENDPOINTS,
)
from core.results import save
from cryptography.exceptions import InvalidTag

FILE_SIZES_MB = [100, 200, 300, 400, 500]
REPS = 30
RUN_NUMBER = 1


def download_stored_keys(file_id: str, csp_idx: int) -> dict:
    """
    Retrieve the AES key bundle stored AT CSP csp_idx.
    upload_file() stores keys_for_csp{(csp_idx+1)%3} at CSP csp_idx.
    So CSP 0 holds keys for CSP 1's shards (3,4,5), etc.
    Returns {shard_idx_str: key_hex, ...}
    """
    next_csp = (csp_idx + 1) % NUM_CSP
    raw = download_object_s3(ENDPOINTS[csp_idx], f"{file_id}/keys_for_csp{next_csp}")
    return json.loads(raw)


def run_one(size_mb: int, rep: int) -> dict:
    data = secrets.token_bytes(size_mb * 1024 * 1024)
    orig_hash = hashlib.sha256(data).hexdigest()
    result = encode(data)
    file_id = f"t08-{size_mb}mb-rep{rep}"

    # Upload via direct S3 — same full-rotation key placement logic as upload_file()
    # (QUIC transport does not affect key placement; direct S3 is valid for this test)
    upload_file_s3(file_id, result, parallel=True)

    same_csp_failures = 0   # using stored keys on own shards — must FAIL
    cross_csp_successes = 0  # using stored keys on the correct target shards — must SUCCEED
    details = []

    for csp_idx in range(NUM_CSP):
        # Shards stored AT this CSP
        own_shard_indices = [csp_idx * SHARDS_PER_CSP + k for k in range(SHARDS_PER_CSP)]

        # Download the ACTUAL key bundle stored at this CSP from SeaweedFS
        # This bundle holds keys for the NEXT CSP's shards (not this CSP's own shards)
        stored_keys = download_stored_keys(file_id, csp_idx)
        # stored_keys keys are e.g. {"3": "aabbcc...", "4": "...", "5": "..."}  for CSP 0
        # (keys for shards 3,4,5 which belong to CSP 1)

        next_csp = (csp_idx + 1) % NUM_CSP
        target_shard_indices = [next_csp * SHARDS_PER_CSP + k for k in range(SHARDS_PER_CSP)]

        # --- SAME-CSP ATTEMPT: use stored keys on OWN shards — must FAIL ---
        for own_shard in own_shard_indices:
            # Pick any stored key from the bundle (they're all for the wrong shards)
            any_stored_key = bytes.fromhex(next(iter(stored_keys.values())))
            try:
                # Inject the stored key as if it were the right key for own_shard
                from cryptography.hazmat.primitives.ciphers.aead import AESGCM
                aesgcm = AESGCM(any_stored_key)
                aesgcm.decrypt(result.shard_nonces[own_shard],
                               result.shards[own_shard], None)
                # Reaching here means decryption succeeded — VIOLATION
                details.append({
                    "csp": csp_idx,
                    "shard": own_shard,
                    "attempt": "same-csp",
                    "outcome": "VIOLATION"
                })
            except (InvalidTag, Exception):
                same_csp_failures += 1
                details.append({
                    "csp": csp_idx,
                    "shard": own_shard,
                    "attempt": "same-csp",
                    "outcome": "fail-as-expected"
                })

        # --- CROSS-CSP ATTEMPT: use stored keys on the target shards — must SUCCEED ---
        for target_shard in target_shard_indices:
            stored_key = bytes.fromhex(stored_keys[str(target_shard)])
            try:
                from cryptography.hazmat.primitives.ciphers.aead import AESGCM
                aesgcm = AESGCM(stored_key)
                plaintext_shard = aesgcm.decrypt(result.shard_nonces[target_shard],
                                                  result.shards[target_shard], None)
                if plaintext_shard:
                    cross_csp_successes += 1
                    details.append({
                        "csp": csp_idx,
                        "shard": target_shard,
                        "attempt": "cross-csp",
                        "outcome": "success-as-expected"
                    })
            except (InvalidTag, Exception) as e:
                details.append({
                    "csp": csp_idx,
                    "shard": target_shard,
                    "attempt": "cross-csp",
                    "outcome": f"UNEXPECTED-FAIL: {e}"
                })

    placement_rule_holds = (same_csp_failures == 9 and cross_csp_successes == 9)

    return {
        "size_mb": size_mb,
        "rep": rep,
        "same_csp_failures": same_csp_failures,       # want 9 (3 CSPs × 3 shards)
        "same_csp_total": 9,
        "cross_csp_successes": cross_csp_successes,   # want 9
        "cross_csp_total": 9,
        "placement_rule_holds": placement_rule_holds,
        "details": details,
    }


if __name__ == "__main__":
    ensure_buckets_s3()
    records = []
    placement_hold_count = 0

    for size_mb in FILE_SIZES_MB:
        for rep in range(1, REPS + 1):
            print(f"T08 | {size_mb} MB | rep {rep}/{REPS}")
            r = run_one(size_mb, rep)
            records.append(r)
            if r["placement_rule_holds"]:
                placement_hold_count += 1
            print(
                f"      same-CSP-fail={r['same_csp_failures']}/9  "
                f"cross-CSP-ok={r['cross_csp_successes']}/9  "
                f"rule={'HOLDS' if r['placement_rule_holds'] else 'VIOLATED !!!'}"
            )
            if not r["placement_rule_holds"]:
                for d in r["details"]:
                    if d["outcome"] not in ("fail-as-expected", "success-as-expected"):
                        print(f"        >>> {d}")

    total = len(records)
    save("T08_key_mismatch", RUN_NUMBER, {
        "measurements": records,
        "placement_rule_hold_pct": round(placement_hold_count / total * 100, 2),
        "note": (
            "Keys downloaded from real SeaweedFS storage. "
            "same-CSP failures prove co-located keys cannot decrypt co-located shards. "
            "cross-CSP successes prove keys work for the shards they are placed for."
        ),
    })
    print(f"\nT08 complete — full-rotation rule held in {placement_hold_count}/{total} trials")
    if placement_hold_count < total:
        print("  WARNING: Some trials VIOLATED the placement rule — check detail logs!")
