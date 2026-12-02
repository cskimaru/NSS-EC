"""
NSS-EC Cloud Client — QUIC Transport
Handles upload/download of shards and SSS shares across 3 simulated CSPs
using QUIC (RFC 9000) instead of TCP/S3.

Full-rotation placement:
  CSP 0 → shards 0,1,2  + stores keys for CSP 1's shards
  CSP 1 → shards 3,4,5  + stores keys for CSP 2's shards
  CSP 2 → shards 6,7,8  + stores keys for CSP 0's shards

QUIC endpoints (each proxied to SeaweedFS S3 by infra/quic_proxy.py):
  CSP 0  AWS-Japan   quic://133.16.241.50:14433
  CSP 1  GCP-APAC    quic://133.16.241.50:14434
  CSP 2  Azure-US    quic://133.16.241.50:14435

Start proxies before running any test:
  bash infra/start_quic_proxies.sh

Author: Noah Kimaru | Kyoto Institute of Technology | 2026
"""

import io
import json
import time
import concurrent.futures
from typing import Optional

import boto3
from botocore.config import Config

from core.nss_ec import (
    RS_N, NUM_CSP, SHARDS_PER_CSP, key_owner,
    EncodeResult, encode, decode, derive_shard_key, NONCE_LEN,
)
from core.quic_transport import SyncQUICEndpoint

# ---------------------------------------------------------------------------
# QUIC endpoint definitions — mirrors MinIO bucket layout
# Data-plane: QUIC via proxies at 127.0.0.1:14433/14434/14435
# Admin-plane: direct boto3/S3 to MinIO at 133.16.241.50:9000/9010/9020
#   (used for LIST, migration, storage measurement, comparison benchmarks only)
# ---------------------------------------------------------------------------
ENDPOINTS = [
    {"name": "AWS-Japan", "quic_host": "127.0.0.1", "quic_port": 14433,
     "bucket": "nss-aws",
     "s3_url": "http://133.16.241.50:9000",
     "s3_access_key": "minioadmin-aws", "s3_secret_key": "NestedSSS_AWS_2025!"},
    {"name": "GCP-APAC",  "quic_host": "127.0.0.1", "quic_port": 14434,
     "bucket": "nss-gcp",
     "s3_url": "http://133.16.241.50:9010",
     "s3_access_key": "minioadmin-gcp", "s3_secret_key": "NestedSSS_GCP_2025!"},
    {"name": "Azure-US",  "quic_host": "127.0.0.1", "quic_port": 14435,
     "bucket": "nss-azure",
     "s3_url": "http://133.16.241.50:9020",
     "s3_access_key": "minioadmin-azure", "s3_secret_key": "NestedSSS_Azure_2025!"},
]

_S3_CFG = Config(max_pool_connections=20, connect_timeout=5, read_timeout=60,
                 retries={"max_attempts": 2, "mode": "adaptive"})


def _make_endpoint(ep: dict) -> SyncQUICEndpoint:
    """Open a synchronous QUIC connection to one CSP proxy (data-plane)."""
    return SyncQUICEndpoint(ep["quic_host"], ep["quic_port"])


def _make_client(ep: dict):
    """
    Direct boto3/S3 client to MinIO (admin-plane: LIST, migration, benchmarks).
    NOT for the main data path — use _make_endpoint / upload_file / download_file.
    """
    return boto3.client(
        "s3",
        endpoint_url=ep["s3_url"],
        aws_access_key_id=ep["s3_access_key"],
        aws_secret_access_key=ep["s3_secret_key"],
        region_name="us-east-1",
        config=_S3_CFG,
    )


def ensure_buckets():
    """
    Warm up all 3 QUIC→MinIO connections by writing and deleting a small probe
    object at each CSP in parallel.

    WHY THIS IS NEEDED
    ==================
    MinIO's first large-object PUT after a cold start is slow (storage
    initialization, volume allocation).  Without warmup, T01's first shard
    upload (≈16.7 MB) times out before MinIO responds.  A tiny 1 KB warmup
    PUT forces MinIO to complete its initialization so the real data PUTs
    succeed within the normal timeout.
    """
    warmup_key = "__warmup_probe__"
    warmup_payload = b"\x00" * 1024  # 1 KB — just enough to wake MinIO

    def _warmup_one(ep: dict):
        try:
            with _make_endpoint(ep) as client:
                client.put(warmup_key, warmup_payload)
                client.delete(warmup_key)
            print(f"  Warmup OK  {ep['name']}")
        except Exception as e:
            # Non-fatal — worst case the first real PUT is slow
            print(f"  Warmup warn  {ep['name']}: {e}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=NUM_CSP) as ex:
        list(ex.map(_warmup_one, ENDPOINTS))


# ---------------------------------------------------------------------------
# Low-level QUIC object helpers
# Used by test scripts that need direct object access (T09, T11, etc.)
# ---------------------------------------------------------------------------
def upload_object(ep_or_client, key_or_bucket, data_or_key=None,
                  data: bytes = None) -> float:
    """
    Upload one object over QUIC.  Two call signatures for backward compat:
      upload_object(endpoint_dict, key, data)
      upload_object(SyncQUICEndpoint, bucket, key, data)   [low-level]
    Returns elapsed seconds.
    """
    if isinstance(ep_or_client, dict):
        ep   = ep_or_client
        key  = key_or_bucket
        payload = data_or_key
        with _make_endpoint(ep) as client:
            t0 = time.perf_counter()
            client.put(key, payload)
            return time.perf_counter() - t0
    else:
        # (SyncQUICEndpoint, bucket_ignored, key, data)
        client  = ep_or_client
        key     = data_or_key
        payload = data
        t0 = time.perf_counter()
        client.put(key, payload)
        return time.perf_counter() - t0


def download_object(ep_or_client, key_or_bucket: str,
                    key: str = None) -> bytes:
    """
    Download one object over QUIC.  Two call signatures:
      download_object(endpoint_dict, key)
      download_object(SyncQUICEndpoint, bucket_ignored, key)
    """
    if isinstance(ep_or_client, dict):
        ep = ep_or_client
        obj_key = key_or_bucket
        with _make_endpoint(ep) as client:
            return client.get(obj_key)
    else:
        client  = ep_or_client
        obj_key = key
        return client.get(obj_key)


# ---------------------------------------------------------------------------
# Full upload — 3 CSPs in parallel, each over its own QUIC connection
# ---------------------------------------------------------------------------
def upload_file(
    file_id: str,
    result: EncodeResult,
    parallel: bool = True,
) -> dict:
    """
    Upload all shards and SSS metadata for one encoded file over QUIC.
    Returns timing dict keyed by csp index.
    """
    timings: dict = {}

    def upload_csp(csp_idx: int) -> float:
        ep = ENDPOINTS[csp_idx]
        t_start = time.perf_counter()

        with _make_endpoint(ep) as client:
            # Upload own shards (nonce prepended to ciphertext)
            for local_i in range(SHARDS_PER_CSP):
                shard_idx = csp_idx * SHARDS_PER_CSP + local_i
                payload = result.shard_nonces[shard_idx] + result.shards[shard_idx]
                client.put(f"{file_id}/shard_{shard_idx}", payload)

            # Shamir SSS share for this CSP
            x, y = result.shamir_shares[csp_idx]
            share_data = json.dumps({
                "x": x, "y": y,
                "padding": result.padding,
                "hash": result.file_hash,
            }).encode()
            client.put(f"{file_id}/share_{csp_idx}", share_data)

            # AES key bundle for NEXT CSP's shards (full-rotation placement)
            next_csp = (csp_idx + 1) % NUM_CSP
            keys_payload: dict = {}
            for local_i in range(SHARDS_PER_CSP):
                shard_idx = next_csp * SHARDS_PER_CSP + local_i
                key = derive_shard_key(result.master_key, shard_idx)
                keys_payload[str(shard_idx)] = key.hex()
            client.put(f"{file_id}/keys_for_csp{next_csp}",
                       json.dumps(keys_payload).encode())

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
    Download and reconstruct file over QUIC.
    Uses any 2 of 3 CSPs (Shamir k=2) and any 6 of 9 shards (RS k=6).
    """
    if available_csps is None:
        available_csps = list(range(NUM_CSP))

    shamir_shares = []
    padding = None
    file_hash = None

    # Collect SSS shares from first 2 available CSPs
    for csp_i in available_csps[:2]:
        ep = ENDPOINTS[csp_i]
        raw = download_object(ep, f"{file_id}/share_{csp_i}")
        meta = json.loads(raw)
        shamir_shares.append((meta["x"], meta["y"]))
        if padding is None:
            padding = meta["padding"]
            file_hash = meta["hash"]

    # Collect shards (first 6 available)
    enc_shards, shard_indices, nonces = [], [], []
    for csp_i in available_csps:
        ep = ENDPOINTS[csp_i]
        with _make_endpoint(ep) as client:
            for local_i in range(SHARDS_PER_CSP):
                shard_idx = csp_i * SHARDS_PER_CSP + local_i
                payload = client.get(f"{file_id}/shard_{shard_idx}")
                nonces.append(payload[:NONCE_LEN])
                enc_shards.append(payload[NONCE_LEN:])
                shard_indices.append(shard_idx)
                if len(enc_shards) == 6:
                    break
        if len(enc_shards) == 6:
            break

    return decode(enc_shards, shard_indices, nonces, shamir_shares, padding, file_hash)


# ---------------------------------------------------------------------------
# Chunked upload / download (keeps per-chunk encode stall < QUIC idle timeout)
# ---------------------------------------------------------------------------
def upload_file_chunked(
    file_id: str,
    data: bytes,
    chunk_size_mb: float = 4.0,
    parallel: bool = True,
) -> dict:
    """
    Encode and upload in chunks. Even under QUIC, smaller encode windows
    reduce peak memory and latency per chunk.
    Stores a manifest so download_file_chunked can reassemble.
    """
    from core.nss_ec import encode_chunked
    chunks = encode_chunked(data, chunk_size_mb)
    num_chunks = len(chunks)
    all_timings: dict = {"num_chunks": num_chunks, "chunks": []}

    for i, chunk_result in enumerate(chunks):
        t = upload_file(f"{file_id}/chunk_{i:04d}", chunk_result, parallel)
        all_timings["chunks"].append(t)

    # Manifest to all 3 CSPs for redundancy
    manifest = json.dumps({
        "num_chunks": num_chunks,
        "chunk_size_mb": chunk_size_mb,
        "original_size_bytes": len(data),
    }).encode()
    for ep in ENDPOINTS:
        upload_object(ep, f"{file_id}/manifest.json", manifest)

    return all_timings


def download_file_chunked(
    file_id: str,
    available_csps: Optional[list] = None,
) -> bytes:
    """
    Download and reassemble a chunked file.
    Reads manifest first, then downloads each chunk via download_file().
    """
    if available_csps is None:
        available_csps = list(range(NUM_CSP))

    manifest = None
    for csp_i in available_csps:
        try:
            raw = download_object(ENDPOINTS[csp_i], f"{file_id}/manifest.json")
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
# Cleanup — delete all QUIC-stored objects for a file_id
# ---------------------------------------------------------------------------
def delete_file_objects(file_id: str, chunked: bool = False, num_chunks: int = 0):
    """
    Delete all objects belonging to file_id from every CSP.
    Call after each trial to prevent storage filling over long test runs.

    Deletes:
      {file_id}/shard_0 .. shard_8
      {file_id}/share_0 .. share_2
      {file_id}/keys_for_csp0 .. keys_for_csp2
    Plus for chunked:
      {file_id}/manifest.json
      {file_id}/chunk_{i:04d}/shard_*, /share_*, /keys_for_csp*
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
        with _make_endpoint(ep) as client:
            for key in keys:
                try:
                    client.delete(key)
                except Exception:
                    pass
