"""
NSS-EC Cloud Client — Direct S3 Transport
Handles upload/download of shards and SSS shares across 3 simulated CSPs
using boto3/S3 directly against MinIO.

Full-rotation placement (novel contribution):
  CSP 0 → shards 0,1,2  + stores keys for CSP 1's shards
  CSP 1 → shards 3,4,5  + stores keys for CSP 2's shards
  CSP 2 → shards 6,7,8  + stores keys for CSP 0's shards

Storage backend: MinIO on TrueNAS (133.16.241.50)
  CSP 0  AWS-Japan   http://133.16.241.50:9000  bucket nss-aws
  CSP 1  GCP-APAC    http://133.16.241.50:9010  bucket nss-gcp
  CSP 2  Azure-US    http://133.16.241.50:9020  bucket nss-azure

Transport note: QUIC (RFC 9000) is the production transport choice —
it eliminates the TCP RTO cliff (RS encode stall ~487ms > RTO_MIN 200ms
causes cwnd reset under TCP). In the lab environment boto3/S3/TCP is used
directly; T13 demonstrates and characterises the TCP RTO problem.

Author: Noah Kimaru | Kyoto Institute of Technology | 2026
"""

import io
import json
import time
import concurrent.futures
from typing import Optional

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from core.nss_ec import (
    RS_N, NUM_CSP, SHARDS_PER_CSP, key_owner,
    EncodeResult, encode, decode, derive_shard_key, NONCE_LEN,
)

# ---------------------------------------------------------------------------
# S3 endpoint definitions — one MinIO instance per simulated CSP
# ---------------------------------------------------------------------------
ENDPOINTS = [
    {
        "name":       "AWS-Japan",
        "s3_url":     "http://133.16.241.50:9000",
        "bucket":     "nss-aws",
        "access_key": "minioadmin-aws",
        "secret_key": "NestedSSS_AWS_2025!",
    },
    {
        "name":       "GCP-APAC",
        "s3_url":     "http://133.16.241.50:9010",
        "bucket":     "nss-gcp",
        "access_key": "minioadmin-gcp",
        "secret_key": "NestedSSS_GCP_2025!",
    },
    {
        "name":       "Azure-US",
        "s3_url":     "http://133.16.241.50:9020",
        "bucket":     "nss-azure",
        "access_key": "minioadmin-azure",
        "secret_key": "NestedSSS_Azure_2025!",
    },
]

_S3_CFG = Config(
    max_pool_connections=20,
    connect_timeout=10,
    read_timeout=120,
    retries={"max_attempts": 3, "mode": "adaptive"},
)


def _make_s3(ep: dict):
    """Return a boto3 S3 client for one CSP endpoint."""
    return boto3.client(
        "s3",
        endpoint_url=ep["s3_url"],
        aws_access_key_id=ep["access_key"],
        aws_secret_access_key=ep["secret_key"],
        region_name="us-east-1",
        config=_S3_CFG,
    )


# ---------------------------------------------------------------------------
# Bucket setup
# ---------------------------------------------------------------------------
def ensure_buckets():
    """Create MinIO buckets if they do not exist yet."""
    for ep in ENDPOINTS:
        s3 = _make_s3(ep)
        bucket = ep["bucket"]
        try:
            s3.head_bucket(Bucket=bucket)
        except ClientError:
            s3.create_bucket(Bucket=bucket)
            print(f"  Created bucket {bucket} on {ep['name']}")


# ---------------------------------------------------------------------------
# Low-level object helpers (used by individual test scripts)
# ---------------------------------------------------------------------------
def upload_object(ep: dict, key: str, data: bytes) -> float:
    """Upload one object to a CSP. Returns elapsed seconds."""
    s3 = _make_s3(ep)
    t0 = time.perf_counter()
    s3.put_object(Bucket=ep["bucket"], Key=key, Body=io.BytesIO(data))
    return time.perf_counter() - t0


def download_object(ep: dict, key: str) -> bytes:
    """Download one object from a CSP."""
    s3 = _make_s3(ep)
    resp = s3.get_object(Bucket=ep["bucket"], Key=key)
    return resp["Body"].read()


def delete_object(ep: dict, key: str) -> None:
    """Delete one object from a CSP (idempotent)."""
    s3 = _make_s3(ep)
    try:
        s3.delete_object(Bucket=ep["bucket"], Key=key)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Full upload — 3 CSPs in parallel
# ---------------------------------------------------------------------------
def upload_file(
    file_id: str,
    result: EncodeResult,
    parallel: bool = True,
) -> dict:
    """
    Upload all shards and SSS metadata for one encoded file.
    Returns timing dict keyed by csp index.
    """
    timings: dict = {}

    def upload_csp(csp_idx: int) -> float:
        ep  = ENDPOINTS[csp_idx]
        s3  = _make_s3(ep)
        bkt = ep["bucket"]
        t_start = time.perf_counter()

        # Upload own shards (nonce prepended to ciphertext)
        for local_i in range(SHARDS_PER_CSP):
            shard_idx = csp_idx * SHARDS_PER_CSP + local_i
            payload = result.shard_nonces[shard_idx] + result.shards[shard_idx]
            s3.put_object(Bucket=bkt, Key=f"{file_id}/shard_{shard_idx}",
                          Body=io.BytesIO(payload))

        # Shamir SSS share for this CSP
        x, y = result.shamir_shares[csp_idx]
        share_data = json.dumps({
            "x": x, "y": y,
            "padding": result.padding,
            "hash": result.file_hash,
        }).encode()
        s3.put_object(Bucket=bkt, Key=f"{file_id}/share_{csp_idx}",
                      Body=io.BytesIO(share_data))

        # AES key bundle for NEXT CSP's shards (full-rotation placement)
        next_csp = (csp_idx + 1) % NUM_CSP
        keys_payload: dict = {}
        for local_i in range(SHARDS_PER_CSP):
            shard_idx = next_csp * SHARDS_PER_CSP + local_i
            key = derive_shard_key(result.master_key, shard_idx)
            keys_payload[str(shard_idx)] = key.hex()
        s3.put_object(Bucket=bkt, Key=f"{file_id}/keys_for_csp{next_csp}",
                      Body=io.BytesIO(json.dumps(keys_payload).encode()))

        return time.perf_counter() - t_start

    if parallel:
        with concurrent.futures.ThreadPoolExecutor(max_workers=NUM_CSP) as ex:
            futures = {ex.submit(upload_csp, i): i for i in range(NUM_CSP)}
            for f in concurrent.futures.as_completed(futures):
                i = futures[f]
                timings[f"csp{i}_upload_s"] = f.result()
    else:
        for i in range(NUM_CSP):
            timings[f"csp{i}_upload_s"] = upload_csp(i)

    return timings


# ---------------------------------------------------------------------------
# Full download — reconstruct from any 2 CSPs + any 6 shards
# ---------------------------------------------------------------------------
def download_file(
    file_id: str,
    available_csps: Optional[list] = None,
) -> bytes:
    """
    Download and reconstruct file.
    Uses any 2 of 3 CSPs (Shamir k=2) and any 6 of 9 shards (RS k=6).
    """
    if available_csps is None:
        available_csps = list(range(NUM_CSP))

    shamir_shares = []
    padding = None
    file_hash = None

    # Collect SSS shares from first 2 available CSPs
    for csp_i in available_csps[:2]:
        ep  = ENDPOINTS[csp_i]
        raw = download_object(ep, f"{file_id}/share_{csp_i}")
        meta = json.loads(raw)
        shamir_shares.append((meta["x"], meta["y"]))
        if padding is None:
            padding   = meta["padding"]
            file_hash = meta["hash"]

    # Collect shards (first 6 available)
    enc_shards, shard_indices, nonces = [], [], []
    for csp_i in available_csps:
        ep = ENDPOINTS[csp_i]
        s3 = _make_s3(ep)
        for local_i in range(SHARDS_PER_CSP):
            shard_idx = csp_i * SHARDS_PER_CSP + local_i
            resp      = s3.get_object(Bucket=ep["bucket"],
                                      Key=f"{file_id}/shard_{shard_idx}")
            payload   = resp["Body"].read()
            nonces.append(payload[:NONCE_LEN])
            enc_shards.append(payload[NONCE_LEN:])
            shard_indices.append(shard_idx)
            if len(enc_shards) == 6:
                break
        if len(enc_shards) == 6:
            break

    return decode(enc_shards, shard_indices, nonces, shamir_shares, padding, file_hash)


# ---------------------------------------------------------------------------
# Chunked upload / download
# ---------------------------------------------------------------------------
def upload_file_chunked(
    file_id: str,
    data: bytes,
    chunk_size_mb: float = 4.0,
    parallel: bool = True,
) -> dict:
    """
    Encode and upload in chunks to keep per-chunk encode stall manageable.
    Stores a manifest so download_file_chunked can reassemble.
    """
    from core.nss_ec import encode_chunked
    chunks     = encode_chunked(data, chunk_size_mb)
    num_chunks = len(chunks)
    all_timings: dict = {"num_chunks": num_chunks, "chunks": []}

    for i, chunk_result in enumerate(chunks):
        t = upload_file(f"{file_id}/chunk_{i:04d}", chunk_result, parallel)
        all_timings["chunks"].append(t)

    # Manifest to all 3 CSPs for redundancy
    manifest = json.dumps({
        "num_chunks":          num_chunks,
        "chunk_size_mb":       chunk_size_mb,
        "original_size_bytes": len(data),
    }).encode()
    for ep in ENDPOINTS:
        upload_object(ep, f"{file_id}/manifest.json", manifest)

    return all_timings


def download_file_chunked(
    file_id: str,
    available_csps: Optional[list] = None,
) -> bytes:
    """Download and reassemble a chunked file."""
    if available_csps is None:
        available_csps = list(range(NUM_CSP))

    manifest = None
    for csp_i in available_csps:
        try:
            raw      = download_object(ENDPOINTS[csp_i], f"{file_id}/manifest.json")
            manifest = json.loads(raw)
            break
        except Exception:
            continue
    if manifest is None:
        raise RuntimeError(
            f"download_file_chunked: manifest not found for file_id={file_id!r}")

    parts = []
    for i in range(manifest["num_chunks"]):
        part = download_file(f"{file_id}/chunk_{i:04d}", available_csps)
        parts.append(part)
    return b"".join(parts)


# ---------------------------------------------------------------------------
# Cleanup — delete all stored objects for a file_id
# ---------------------------------------------------------------------------
def delete_file_objects(file_id: str, chunked: bool = False, num_chunks: int = 0):
    """
    Delete all objects belonging to file_id from every CSP.
    Call after each trial to prevent storage filling over long test runs.
    """
    keys: list = []
    for i in range(RS_N):
        keys.append(f"{file_id}/shard_{i}")
    for csp in range(NUM_CSP):
        keys.append(f"{file_id}/share_{csp}")
        keys.append(f"{file_id}/keys_for_csp{(csp + 1) % NUM_CSP}")

    if chunked:
        keys.append(f"{file_id}/manifest.json")
        for ci in range(num_chunks):
            prefix = f"{file_id}/chunk_{ci:04d}"
            for i in range(RS_N):
                keys.append(f"{prefix}/shard_{i}")
            for csp in range(NUM_CSP):
                keys.append(f"{prefix}/share_{csp}")
                keys.append(f"{prefix}/keys_for_csp{(csp + 1) % NUM_CSP}")

    for ep in ENDPOINTS:
        for key in keys:
            delete_object(ep, key)
