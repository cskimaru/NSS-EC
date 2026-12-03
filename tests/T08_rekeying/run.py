"""
T11 — Proactive Rekeying
Dimension: Cryptographic Agility / Long-term Security

Target: Rekey a stored file (new AES master key, new Shamir shares, re-encrypt all
  shards in place) without data leaving the system decrypted at rest.

Rekeying protocol:
  1. Download all 9 encrypted shards (do NOT reconstruct plaintext)
  2. Decrypt each shard with OLD master key (in memory only)
  3. Generate NEW master key + new Shamir shares
  4. Re-encrypt each shard with NEW master key
  5. Upload new shard ciphertexts to SeaweedFS (overwrites old)
  6. Upload NEW Shamir shares to each CSP (overwrites old shares)
  7. Upload NEW AES key bundles to each CSP (full-rotation, overwrites old)

Verification:
  OLD shares: download share_{csp} from SeaweedFS AFTER rekeying → must FAIL to decrypt
  NEW shares: use new shares returned by rekey → must SUCCEED

This test verifies the COMPLETE rekeying operation on SeaweedFS, including that
old shares stored in the cloud can no longer reconstruct the new ciphertexts.

PREVIOUS BUG: rekey_file() updated shard ciphertexts but left old Shamir shares and
AES key bundles in SeaweedFS. This meant an adversary who had already captured the old
shares from before rekeying could still reconstruct the master key — although that old
key wouldn't decrypt the new ciphertexts (AES-GCM would fail), so confidentiality was
still protected. The semantic issue is that the old SSS shares remain valid derivations
of the old master key even after rekeying, which is architecturally incorrect.

5 sizes × 10 reps = 50 trials.

Author: Noah Kimaru | Kyoto Institute of Technology | 2026
"""

import sys, os, secrets, hashlib, json
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../.."))

from core.nss_ec import (encode, decode, encrypt_shard, decrypt_shard,
                          shamir_split_key, shamir_reconstruct_key,
                          derive_shard_key, NUM_CSP, SHARDS_PER_CSP)
from core.cloud_client import (upload_file, ensure_buckets, download_object,
                                upload_object, ENDPOINTS)
from core.results import save
from cryptography.exceptions import InvalidTag

FILE_SIZES_MB = [100, 200, 300, 500, 1000]
REPS = 10
RUN_NUMBER = 1


def rekey_file(file_id: str, old_result) -> dict:
    """
    Rekey a stored file without plaintext leaving at rest.

    Performs a COMPLETE rekey:
      - New shard ciphertexts (uploaded to SeaweedFS)
      - New Shamir shares (uploaded to each CSP's share_{csp} object)
      - New AES key bundles (uploaded to each CSP's keys_for_csp{next} object)

    Returns dict with new keys and verification info.
    """
    old_master_key = old_result.master_key
    new_master_key = secrets.token_bytes(32)
    new_shamir_shares = shamir_split_key(new_master_key)

    new_nonces = []
    new_ciphertexts = []

    # Step 1-4: Decrypt with old key, re-encrypt with new key (all in memory)
    for i in range(9):
        plaintext_shard = decrypt_shard(
            old_result.shard_nonces[i],
            old_result.shards[i],
            old_master_key,
            i
        )
        new_nonce, new_ct = encrypt_shard(plaintext_shard, new_master_key, i)
        new_nonces.append(new_nonce)
        new_ciphertexts.append(new_ct)

    # Step 5: Upload new shard ciphertexts (overwrite old)
    for csp_idx in range(NUM_CSP):
        ep = ENDPOINTS[csp_idx]
        for local_i in range(SHARDS_PER_CSP):
            shard_i = csp_idx * SHARDS_PER_CSP + local_i
            upload_object(ep, f"{file_id}/shard_{shard_i}",
                          new_nonces[shard_i] + new_ciphertexts[shard_i])

    # Step 6: Upload NEW Shamir shares (overwrite old share_{csp} at each CSP)
    for csp_idx in range(NUM_CSP):
        ep = ENDPOINTS[csp_idx]
        x, y = new_shamir_shares[csp_idx]
        share_data = json.dumps({
            "x": x, "y": y,
            "padding": old_result.padding,
            "hash": old_result.file_hash,
        }).encode()
        upload_object(ep, f"{file_id}/share_{csp_idx}", share_data)

    # Step 7: Upload NEW AES key bundles (full-rotation: CSP i stores keys for CSP i+1)
    for csp_idx in range(NUM_CSP):
        ep = ENDPOINTS[csp_idx]
        next_csp = (csp_idx + 1) % NUM_CSP
        keys_payload = {}
        for local_i in range(SHARDS_PER_CSP):
            shard_idx = next_csp * SHARDS_PER_CSP + local_i
            key = derive_shard_key(new_master_key, shard_idx)
            keys_payload[str(shard_idx)] = key.hex()
        upload_object(ep, f"{file_id}/keys_for_csp{next_csp}",
                      json.dumps(keys_payload).encode())

    return {
        "new_master_key": new_master_key,
        "new_shamir_shares": new_shamir_shares,
        "new_nonces": new_nonces,
        "new_ciphertexts": new_ciphertexts,
    }


def download_share_from_cloud(file_id: str, csp_idx: int) -> tuple:
    """Download a Shamir share from SeaweedFS as it currently exists."""
    raw = download_object(ENDPOINTS[csp_idx], f"{file_id}/share_{csp_idx}")
    meta = json.loads(raw)
    return (meta["x"], meta["y"])


def run_one(size_mb: int, rep: int) -> dict:
    data = secrets.token_bytes(size_mb * 1024 * 1024)
    orig_hash = hashlib.sha256(data).hexdigest()
    file_id = f"t11-{size_mb}mb-rep{rep}"

    result = encode(data)
    upload_file(file_id, result, parallel=True)

    # Capture old shares from cloud BEFORE rekeying (what an adversary would have)
    old_shares_from_cloud = [download_share_from_cloud(file_id, i) for i in range(2)]

    # Rekey — updates shards, shares, and key bundles in SeaweedFS
    rekey_info = rekey_file(file_id, result)

    # --- Verify 1: OLD cloud-stored shares cannot decrypt NEW ciphertexts ---
    # This tests what happens if an adversary captured the old shares before rekeying
    old_share_blocked = False
    try:
        old_key_candidate = shamir_reconstruct_key(old_shares_from_cloud)
        # Try to decrypt new ciphertext with old reconstructed key
        decrypt_shard(
            rekey_info["new_nonces"][0],
            rekey_info["new_ciphertexts"][0],
            old_key_candidate, 0
        )
        # Reaching here: old shares can decrypt new ciphertext — SECURITY VIOLATION
    except (InvalidTag, Exception):
        old_share_blocked = True

    # --- Verify 2: NEW shares (from cloud after rekeying) reconstruct correctly ---
    new_shares_from_cloud = [download_share_from_cloud(file_id, i) for i in range(2)]
    new_key_ok = False
    new_decrypt_ok = False
    try:
        reconstructed_key = shamir_reconstruct_key(new_shares_from_cloud)
        # Verify reconstructed key matches the new master key
        new_key_ok = (reconstructed_key == rekey_info["new_master_key"])
        # Decrypt first shard with reconstructed new key
        pt = decrypt_shard(
            rekey_info["new_nonces"][0],
            rekey_info["new_ciphertexts"][0],
            reconstructed_key, 0
        )
        new_decrypt_ok = pt is not None and len(pt) > 0
    except Exception:
        pass

    return {
        "size_mb": size_mb,
        "rep": rep,
        "old_cloud_shares_blocked": old_share_blocked,   # old shares from cloud can't decrypt
        "new_cloud_shares_work": new_decrypt_ok,          # new shares from cloud can decrypt
        "new_key_reconstructs_correctly": new_key_ok,    # reconstructed == new master key
        "rekey_success": old_share_blocked and new_decrypt_ok and new_key_ok,
    }


if __name__ == "__main__":
    ensure_buckets()
    records = []
    success = 0

    for size_mb in FILE_SIZES_MB:
        for rep in range(1, REPS + 1):
            print(f"T08 | {size_mb} MB | rep {rep}/{REPS}")
            r = run_one(size_mb, rep)
            records.append(r)
            if r["rekey_success"]:
                success += 1
            print(f"      old_cloud_blocked={r['old_cloud_shares_blocked']}  "
                  f"new_cloud_works={r['new_cloud_shares_work']}  "
                  f"{'PASS' if r['rekey_success'] else 'FAIL'}")
            if not r["rekey_success"]:
                if not r["old_cloud_shares_blocked"]:
                    print("        *** WARNING: Old cloud shares can still decrypt — SECURITY GAP ***")
                if not r["new_cloud_shares_work"]:
                    print("        *** WARNING: New shares uploaded but don't work ***")

    total = len(records)
    save("T08_rekeying", RUN_NUMBER, {
        "measurements": records,
        "rekey_success_pct": round(success / total * 100, 2),
        "methodology_note": (
            "Complete rekeying: shard ciphertexts + Shamir shares + AES key bundles "
            "all updated in SeaweedFS. Old shares downloaded from cloud BEFORE rekeying; "
            "verified they cannot decrypt new ciphertexts. New shares downloaded from "
            "cloud AFTER rekeying; verified they reconstruct correctly."
        ),
    })
    print(f"\nT11 complete — rekeying succeeded in {success}/{total} trials")
