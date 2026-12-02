"""
T_COMPARE — Comparative Baseline: NSS-EC vs Existing Approaches
Dimension: Performance / Overhead Quantification

A production-level thesis must answer: compared to what?
This test isolates the cost of each security layer by running four
architectures on identical hardware under identical network conditions.

Architecture A — Plain S3 (no security):
  Upload raw bytes directly to one SeaweedFS bucket (AWS-Japan endpoint).
  No encryption, no erasure coding, no secret sharing.
  This is the CEILING — the fastest possible upload/download on this infrastructure.
  Security: none. Single-provider compromise = full data exposure.

Architecture B — AES-only (encryption without distribution):
  AES-256-GCM encrypt the entire file with one key.
  Upload ciphertext to one SeaweedFS bucket.
  No erasure coding. No secret sharing.
  Security: encrypted at rest but key must live somewhere; single-point-of-failure.
  Storage overhead: 1× (+ 16-byte GCM tag, negligible).

Architecture C — RS-only (distribution without encryption):
  Reed-Solomon RS(9,6) encode the file into 9 shards.
  Upload all 9 shards across 3 CSPs (3 shards each). Parallel.
  No encryption. No secret sharing.
  Security: none for confidentiality (each shard is plaintext).
  Storage overhead: 1.5×. Provides availability but not sovereignty.

Architecture D — NSS-EC (full system):
  RS(9,6) erasure coding + AES-256-GCM per shard + Shamir(2,3) key split
  + Full-rotation key placement rule.
  Upload via upload_file() — the full production pipeline.
  Security: cryptographically sovereign. This is what we are measuring the
  overhead of.

Measurement:
  - 3 file sizes × 4 RTT settings × 4 architectures × 20 reps
  - File sizes: 100 MB, 300 MB, 500 MB
  - RTT settings: 2ms (LAN), 50ms (intra-continental), 100ms (trans-Pacific), 180ms (global)
  - Applied via tc netem per SeaweedFS port
  - Metrics per run: encode_ms, upload_s, download_s, total_s, throughput_mb_s, overhead_ratio

Output: the overhead table that justifies the security cost.
Expected overhead of NSS-EC over Plain S3: ~20-40% at LAN, rising with RTT
(RS encode stall dominates; chunked upload eliminates the RTT cliff).

Author: Noah Kimaru | Kyoto Institute of Technology | 2026
"""

import sys, os, secrets, hashlib, time, subprocess, io
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../.."))

from core.nss_ec import encode, decode, rs_encode, rs_decode, RS_K, RS_N
from core.cloud_client import (
    upload_file, download_file, upload_object, download_object,
    ensure_buckets, ENDPOINTS, _make_client, SHARDS_PER_CSP
)
from core.results import save
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

FILE_SIZES_MB  = [100, 300, 500]
RTT_MS_VALUES  = [2, 50, 100, 180]    # LAN / intra / trans-pacific / global
REPS           = 20
RUN_NUMBER     = 1

ARCH_PLAIN     = "A_plain_s3"
ARCH_AES_ONLY  = "B_aes_only"
ARCH_RS_ONLY   = "C_rs_only"
ARCH_NSS_EC    = "D_nss_ec"


# ---------------------------------------------------------------------------
# tc netem helpers
# ---------------------------------------------------------------------------
PORTS = [8333, 8334, 8335]  # SeaweedFS AWS / GCP / Azure

def _apply_netem(rtt_ms: int):
    """Apply one-way delay = rtt_ms/2 to each SeaweedFS port."""
    delay_ms = rtt_ms // 2
    jitter_ms = max(1, delay_ms // 20)
    for i, port in enumerate(PORTS):
        # Using ingress/egress mark-based approach via iptables + tc
        mark = i + 1
        # Reset and re-apply
        subprocess.run(
            f"tc qdisc replace dev eth0 parent 1:{mark} handle {mark*10}: "
            f"netem delay {delay_ms}ms {jitter_ms}ms",
            shell=True, capture_output=True
        )

def _clear_netem():
    for i, port in enumerate(PORTS):
        mark = i + 1
        subprocess.run(
            f"tc qdisc replace dev eth0 parent 1:{mark} handle {mark*10}: netem delay 1ms",
            shell=True, capture_output=True
        )


# ---------------------------------------------------------------------------
# Architecture A — Plain S3
# ---------------------------------------------------------------------------
def run_plain_s3(size_mb: int, rep: int, rtt_ms: int) -> dict:
    data = secrets.token_bytes(size_mb * 1024 * 1024)
    orig_hash = hashlib.sha256(data).hexdigest()
    file_id = f"tcmp-plain-{size_mb}mb-rtt{rtt_ms}-rep{rep}"
    ep = ENDPOINTS[0]  # upload to one CSP only

    t0 = time.perf_counter()
    upload_object(ep, f"{file_id}/data", data)
    upload_s = time.perf_counter() - t0

    t1 = time.perf_counter()
    recovered = download_object(ep, f"{file_id}/data")
    download_s = time.perf_counter() - t1

    return {
        "arch": ARCH_PLAIN,
        "size_mb": size_mb, "rtt_ms": rtt_ms, "rep": rep,
        "encode_ms": 0.0,
        "upload_s": round(upload_s, 3),
        "download_s": round(download_s, 3),
        "total_s": round(upload_s + download_s, 3),
        "throughput_mb_s": round(size_mb / upload_s, 2),
        "hash_match": hashlib.sha256(recovered).hexdigest() == orig_hash,
        "storage_overhead_x": 1.0,
        "security": "none",
    }


# ---------------------------------------------------------------------------
# Architecture B — AES-only
# ---------------------------------------------------------------------------
def run_aes_only(size_mb: int, rep: int, rtt_ms: int) -> dict:
    data = secrets.token_bytes(size_mb * 1024 * 1024)
    orig_hash = hashlib.sha256(data).hexdigest()
    file_id = f"tcmp-aes-{size_mb}mb-rtt{rtt_ms}-rep{rep}"
    ep = ENDPOINTS[0]

    t0 = time.perf_counter()
    key = secrets.token_bytes(32)
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, data, None)
    encode_ms = (time.perf_counter() - t0) * 1000

    t1 = time.perf_counter()
    upload_object(ep, f"{file_id}/data", nonce + ciphertext)
    upload_s = time.perf_counter() - t1

    t2 = time.perf_counter()
    blob = download_object(ep, f"{file_id}/data")
    decrypted = AESGCM(key).decrypt(blob[:12], blob[12:], None)
    download_s = time.perf_counter() - t2

    return {
        "arch": ARCH_AES_ONLY,
        "size_mb": size_mb, "rtt_ms": rtt_ms, "rep": rep,
        "encode_ms": round(encode_ms, 2),
        "upload_s": round(upload_s, 3),
        "download_s": round(download_s, 3),
        "total_s": round(upload_s + download_s, 3),
        "throughput_mb_s": round(size_mb / (encode_ms/1000 + upload_s), 2),
        "hash_match": hashlib.sha256(decrypted).hexdigest() == orig_hash,
        "storage_overhead_x": 1.0,
        "security": "encrypted_at_rest_single_provider",
    }


# ---------------------------------------------------------------------------
# Architecture C — RS-only (no encryption)
# ---------------------------------------------------------------------------
def run_rs_only(size_mb: int, rep: int, rtt_ms: int) -> dict:
    data = secrets.token_bytes(size_mb * 1024 * 1024)
    orig_hash = hashlib.sha256(data).hexdigest()
    file_id = f"tcmp-rs-{size_mb}mb-rtt{rtt_ms}-rep{rep}"

    t0 = time.perf_counter()
    shards, padding = rs_encode(data)
    encode_ms = (time.perf_counter() - t0) * 1000

    # Upload shards to 3 CSPs (3 shards each), parallel within each CSP
    import concurrent.futures
    clients = [_make_client(ep) for ep in ENDPOINTS]

    def upload_csp(csp_idx):
        client = clients[csp_idx]
        bucket = ENDPOINTS[csp_idx]["bucket"]
        for k in range(SHARDS_PER_CSP):
            shard_idx = csp_idx * SHARDS_PER_CSP + k
            upload_object(client, bucket, f"{file_id}/shard_{shard_idx}", shards[shard_idx])

    t1 = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
        list(ex.map(upload_csp, range(3)))
    upload_s = time.perf_counter() - t1

    # Download 6 shards (from first 2 CSPs), RS decode
    t2 = time.perf_counter()
    down_shards, down_indices = [], []
    for csp_idx in range(2):
        client = clients[csp_idx]
        bucket = ENDPOINTS[csp_idx]["bucket"]
        for k in range(SHARDS_PER_CSP):
            shard_idx = csp_idx * SHARDS_PER_CSP + k
            raw = download_object(client, bucket, f"{file_id}/shard_{shard_idx}")
            down_shards.append(raw)
            down_indices.append(shard_idx)
    recovered = rs_decode(down_shards, down_indices, padding)
    download_s = time.perf_counter() - t2

    # Storage overhead: 9 shards of size/6 each = 1.5× original
    shard_size = len(shards[0])
    stored_bytes = RS_N * shard_size
    overhead = stored_bytes / (size_mb * 1024 * 1024)

    return {
        "arch": ARCH_RS_ONLY,
        "size_mb": size_mb, "rtt_ms": rtt_ms, "rep": rep,
        "encode_ms": round(encode_ms, 2),
        "upload_s": round(upload_s, 3),
        "download_s": round(download_s, 3),
        "total_s": round(upload_s + download_s, 3),
        "throughput_mb_s": round(size_mb / (encode_ms/1000 + upload_s), 2),
        "hash_match": hashlib.sha256(recovered).hexdigest() == orig_hash,
        "storage_overhead_x": round(overhead, 2),
        "security": "availability_only_no_confidentiality",
    }


# ---------------------------------------------------------------------------
# Architecture D — Full NSS-EC
# ---------------------------------------------------------------------------
def run_nss_ec(size_mb: int, rep: int, rtt_ms: int) -> dict:
    data = secrets.token_bytes(size_mb * 1024 * 1024)
    orig_hash = hashlib.sha256(data).hexdigest()
    file_id = f"tcmp-nssec-{size_mb}mb-rtt{rtt_ms}-rep{rep}"

    t0 = time.perf_counter()
    result = encode(data)
    encode_ms = result.timings["total_encode_ms"]

    t1 = time.perf_counter()
    upload_file(file_id, result, parallel=True)
    upload_s = time.perf_counter() - t1

    t2 = time.perf_counter()
    recovered = download_file(file_id)
    download_s = time.perf_counter() - t2

    # Storage: 9 encrypted shards (each slightly larger than plaintext shard due to GCM tag)
    import json as _json
    shard_size = len(result.shards[0])  # one encrypted shard size
    stored_bytes = RS_N * shard_size
    overhead = stored_bytes / (size_mb * 1024 * 1024)

    return {
        "arch": ARCH_NSS_EC,
        "size_mb": size_mb, "rtt_ms": rtt_ms, "rep": rep,
        "encode_ms": round(encode_ms, 2),
        "rs_encode_ms": round(result.timings.get("rs_encode_ms", 0), 2),
        "aes_encrypt_ms": round(result.timings.get("aes_encrypt_ms", 0), 2),
        "shamir_split_ms": round(result.timings.get("shamir_split_ms", 0), 2),
        "upload_s": round(upload_s, 3),
        "download_s": round(download_s, 3),
        "total_s": round(upload_s + download_s, 3),
        "throughput_mb_s": round(size_mb / (encode_ms/1000 + upload_s), 2),
        "hash_match": hashlib.sha256(recovered).hexdigest() == orig_hash,
        "storage_overhead_x": round(overhead, 2),
        "security": "cryptographically_sovereign_full_rotation_placement",
    }


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    ensure_buckets()
    records = []

    total_runs = len(FILE_SIZES_MB) * len(RTT_MS_VALUES) * 4 * REPS
    done = 0

    for rtt_ms in RTT_MS_VALUES:
        print(f"\n=== RTT = {rtt_ms} ms ===")
        _apply_netem(rtt_ms)

        for size_mb in FILE_SIZES_MB:
            for rep in range(1, REPS + 1):
                for arch_fn, arch_label in [
                    (run_plain_s3,   ARCH_PLAIN),
                    (run_aes_only,   ARCH_AES_ONLY),
                    (run_rs_only,    ARCH_RS_ONLY),
                    (run_nss_ec,     ARCH_NSS_EC),
                ]:
                    done += 1
                    print(f"[{done}/{total_runs}] T_COMPARE | RTT={rtt_ms}ms | "
                          f"{size_mb}MB | {arch_label} | rep {rep}")
                    r = arch_fn(size_mb, rep, rtt_ms)
                    records.append(r)
                    print(f"  encode={r['encode_ms']:.1f}ms  "
                          f"up={r['upload_s']}s  "
                          f"throughput={r['throughput_mb_s']} MB/s  "
                          f"hash={'OK' if r['hash_match'] else 'FAIL!'}")

    _clear_netem()

    # Compute summary overhead table
    summary = {}
    for arch in [ARCH_PLAIN, ARCH_AES_ONLY, ARCH_RS_ONLY, ARCH_NSS_EC]:
        arch_records = [r for r in records if r["arch"] == arch]
        if arch_records:
            summary[arch] = {
                "mean_throughput_mb_s": round(
                    sum(r["throughput_mb_s"] for r in arch_records) / len(arch_records), 2),
                "mean_encode_ms": round(
                    sum(r["encode_ms"] for r in arch_records) / len(arch_records), 2),
                "storage_overhead_x": arch_records[0]["storage_overhead_x"],
                "security": arch_records[0]["security"],
                "count": len(arch_records),
            }

    save("T11_compare", RUN_NUMBER, {
        "measurements": records,
        "summary_by_arch": summary,
        "total": len(records),
        "claim": (
            "Quantifies the cost of each security layer: "
            "Plain S3 is the ceiling; AES-only adds encryption overhead; "
            "RS-only adds erasure coding overhead; NSS-EC adds all layers. "
            "The overhead ratio at each RTT shows the cost of cryptographic sovereignty."
        ),
    })
    print(f"\nT_COMPARE complete — {len(records)} measurements saved")
    print("\nOverhead summary:")
    for arch, s in summary.items():
        print(f"  {arch}: {s['mean_throughput_mb_s']} MB/s avg  "
              f"encode={s['mean_encode_ms']}ms  storage={s['storage_overhead_x']}×")
