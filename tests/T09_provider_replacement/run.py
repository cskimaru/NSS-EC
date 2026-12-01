"""
T09 — Provider Replacement
Dimension: Availability / Operational Continuity

Target: Simulate full CSP replacement (data migration) without service disruption.
  Old CSP goes offline. All objects from old CSP are migrated to a replacement bucket.
  File retrieval continues from [CSP0, CSP1, replacement].
  10 sizes × 10 reps.

SeaweedFS object naming (full-rotation rule):
  Shard ciphertexts (nonce prepended):  {file_id}/shard_{i}
  Shamir SSS share:                     {file_id}/share_{csp_idx}
  AES key bundle (for NEXT CSP shards): {file_id}/keys_for_csp{(csp_idx+1)%3}

Migration: CSP 2 (Azure-US) is replaced with REPLACEMENT_BUCKET on the same endpoint.
  After migration, download is attempted using CSP 0, CSP 1, and the replacement
  bucket (by temporarily patching the endpoint config).

Expected: 100% hash match after CSP replacement.

Fixes applied vs prior version:
  - Wrong key suffix "nonce_{i}" removed — nonce is prepended to shard bytes, not separate
  - "shamir_share_{csp}" → "share_{csp}"
  - "aes_key_{csp}" → "keys_for_csp{(csp+1)%3}"
  - download now reads from the replacement bucket (not just CSP 0+1)

Author: Noah Kimaru | Kyoto Institute of Technology | 2026
"""

import sys, os, secrets, hashlib, time, json
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../.."))

from core.nss_ec import encode, NUM_CSP, SHARDS_PER_CSP
from core.cloud_client import (upload_file, download_file, download_object,
                                upload_object, ensure_buckets, ENDPOINTS, _make_client)
from core.results import save

FILE_SIZES_MB = [100, 200, 300, 400, 500, 600, 700, 800, 900, 1000]
REPS = 10
RUN_NUMBER = 1

REPLACEMENT_BUCKET = "nss-csp2-replacement"


def migrate_csp(file_id: str, old_csp: int, new_bucket: str):
    """
    Copy ALL objects belonging to old_csp's file into a replacement bucket.

    Objects stored at CSP old_csp (using actual SeaweedFS key names):
      - shard_{i}  for i in [old_csp*3, old_csp*3+1, old_csp*3+2]
        (each object contains 12-byte nonce prepended to AES-GCM ciphertext)
      - share_{old_csp}
        (Shamir SSS share: JSON {"x":…, "y":…, "padding":…, "hash":…})
      - keys_for_csp{(old_csp+1)%3}
        (AES key bundle: JSON {shard_idx: key_hex, …} for the NEXT CSP's shards)
    """
    client = _make_client(ENDPOINTS[old_csp])
    old_bucket = ENDPOINTS[old_csp]["bucket"]
    next_csp = (old_csp + 1) % NUM_CSP

    keys_to_migrate = []

    # Shard ciphertexts (nonce is prepended — one object per shard, not two)
    for shard_i in range(old_csp * SHARDS_PER_CSP, old_csp * SHARDS_PER_CSP + SHARDS_PER_CSP):
        keys_to_migrate.append(f"shard_{shard_i}")

    # Shamir SSS share stored at this CSP
    keys_to_migrate.append(f"share_{old_csp}")

    # AES key bundle for the NEXT CSP's shards (full-rotation placement)
    keys_to_migrate.append(f"keys_for_csp{next_csp}")

    migrated = 0
    errors = []
    for key_suffix in keys_to_migrate:
        full_key = f"{file_id}/{key_suffix}"
        try:
            obj = client.get_object(Bucket=old_bucket, Key=full_key)
            data = obj["Body"].read()
            client.put_object(Bucket=new_bucket, Key=full_key, Body=data)
            migrated += 1
        except Exception as e:
            errors.append(f"{key_suffix}: {e}")

    return migrated, errors


def download_via_replacement(file_id: str, replacement_bucket: str) -> bytes:
    """
    Download file using CSP 0, CSP 1, and the replacement bucket (substituting CSP 2).
    Temporarily overrides ENDPOINTS[2]["bucket"] to point to the replacement bucket,
    then restores it.
    """
    original_bucket = ENDPOINTS[2]["bucket"]
    ENDPOINTS[2]["bucket"] = replacement_bucket
    try:
        recovered = download_file(file_id, available_csps=[0, 1, 2])
    finally:
        ENDPOINTS[2]["bucket"] = original_bucket  # always restore
    return recovered


def run_one(size_mb: int, rep: int) -> dict:
    data = secrets.token_bytes(size_mb * 1024 * 1024)
    orig_hash = hashlib.sha256(data).hexdigest()
    file_id = f"t09-{size_mb}mb-rep{rep}"

    result = encode(data)
    upload_file(file_id, result, parallel=True)

    # Simulate replacing CSP2 (Azure-US) with a new bucket
    t_migrate = time.perf_counter()
    migrated_count, migrate_errors = migrate_csp(file_id, old_csp=2, new_bucket=REPLACEMENT_BUCKET)
    migrate_ms = (time.perf_counter() - t_migrate) * 1000

    # Download via [CSP0, CSP1, replacement] — this tests the actual replacement path
    t_recover = time.perf_counter()
    try:
        recovered = download_via_replacement(file_id, REPLACEMENT_BUCKET)
        hash_match = hashlib.sha256(recovered).hexdigest() == orig_hash
        recover_error = None
    except Exception as e:
        hash_match = False
        recover_error = str(e)
    recover_s = time.perf_counter() - t_recover

    return {
        "size_mb": size_mb,
        "rep": rep,
        "migrate_ms": round(migrate_ms, 1),
        "migrated_objects": migrated_count,
        "migrate_errors": migrate_errors,
        "recover_s": round(recover_s, 3),
        "hash_match": hash_match,
        "recover_error": recover_error,
    }


if __name__ == "__main__":
    # Create replacement bucket on the same SeaweedFS endpoint as CSP2 (Azure port 8335)
    client = _make_client(ENDPOINTS[2])
    try:
        client.create_bucket(Bucket=REPLACEMENT_BUCKET)
        print(f"  Created replacement bucket: {REPLACEMENT_BUCKET}")
    except Exception:
        pass  # already exists

    ensure_buckets()
    records = []
    success = 0

    for size_mb in FILE_SIZES_MB:
        for rep in range(1, REPS + 1):
            print(f"T09 | {size_mb} MB | rep {rep}/{REPS}")
            r = run_one(size_mb, rep)
            records.append(r)
            if r["hash_match"]:
                success += 1
            status = "OK" if r["hash_match"] else "FAIL"
            print(f"      migrate={r['migrate_ms']:.0f}ms ({r['migrated_objects']} objects)  "
                  f"recover={r['recover_s']}s  hash={status}")
            if r["migrate_errors"]:
                print(f"      MIGRATION ERRORS: {r['migrate_errors']}")
            if r["recover_error"]:
                print(f"      RECOVERY ERROR: {r['recover_error']}")

    total = len(records)
    save("T09_provider_replacement", RUN_NUMBER, {
        "measurements": records,
        "success_rate_pct": round(success / total * 100, 2),
        "methodology_note": (
            "CSP 2 fully replaced. Migration copies shard_{i}, share_{csp}, "
            "keys_for_csp{next} — correct SeaweedFS object key names. "
            "Recovery uses replacement bucket directly, not CSP 0+1 bypass. "
            "ENDPOINTS[2][bucket] patched for download, then restored."
        ),
    })
    print(f"\nT09 complete — {success}/{total} successful after provider replacement")
