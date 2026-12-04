"""
Storage layer: one Store per provider plus the NSS-EC client that applies the
full-rotation placement rule on top of them.

Object layout at provider i for file F:
  F/shard_<j>            nonce || AES-GCM ciphertext, for j in shards_of(i)
  F/share_<i>            JSON {x, y, padding, size, version, file_mac}
  F/keys_for_csp<i+1>    JSON {shard_index: hex AES key} for provider (i+1)'s shards

Transports: "s3" (boto3 over TCP), "s3-chunked" (same, file split into chunks),
"quic" (infra/quic_proxy.py), and "memory" (in-process, for unit tests and --dry-run).

Author: Noah Kimaru | Kyoto Institute of Technology | 2026
"""

from __future__ import annotations

import concurrent.futures
import itertools
import json
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Optional

from cryptography.exceptions import InvalidTag

from nssec import pipeline as P
from nssec.config import credentials


# ---------------------------------------------------------------------------
# Stores
# ---------------------------------------------------------------------------
class Store:
    name = "store"

    def put(self, key: str, data: bytes) -> None: ...
    def get(self, key: str) -> bytes: ...
    def delete(self, key: str) -> None: ...
    def list_sizes(self, prefix: str) -> dict[str, int]: ...
    def ensure(self) -> None: ...


class MemoryStore(Store):
    """In-process store. Shared dict per name so several clients see the same data."""
    _buckets: dict[str, dict[str, bytes]] = {}
    _lock = threading.Lock()

    def __init__(self, name: str):
        self.name = name
        with self._lock:
            self.objects = self._buckets.setdefault(name, {})

    def put(self, key, data):
        self.objects[key] = bytes(data)

    def get(self, key):
        try:
            return self.objects[key]
        except KeyError:
            raise KeyError(f"{self.name}: no object {key}") from None

    def delete(self, key):
        self.objects.pop(key, None)

    def list_sizes(self, prefix):
        return {k: len(v) for k, v in list(self.objects.items()) if k.startswith(prefix)}

    def ensure(self):
        pass

    @classmethod
    def reset(cls):
        with cls._lock:
            for b in cls._buckets.values():
                b.clear()


class S3Store(Store):
    def __init__(self, name: str, s3_url: str, bucket: str, access_key: str,
                 secret_key: str, region: str = "us-east-1"):
        import boto3
        from botocore.config import Config
        self.name, self.bucket = name, bucket
        self.client = boto3.client(
            "s3", endpoint_url=s3_url, aws_access_key_id=access_key,
            aws_secret_access_key=secret_key, region_name=region,
            config=Config(max_pool_connections=20, connect_timeout=10, read_timeout=300,
                          retries={"max_attempts": 3, "mode": "standard"}))

    def put(self, key, data):
        self.client.put_object(Bucket=self.bucket, Key=key, Body=data)

    def get(self, key):
        return self.client.get_object(Bucket=self.bucket, Key=key)["Body"].read()

    def delete(self, key):
        self.client.delete_object(Bucket=self.bucket, Key=key)

    def list_sizes(self, prefix):
        out = {}
        for page in self.client.get_paginator("list_objects_v2").paginate(Bucket=self.bucket, Prefix=prefix):
            for obj in page.get("Contents", []):
                out[obj["Key"]] = obj["Size"]
        return out

    def ensure(self):
        try:
            self.client.head_bucket(Bucket=self.bucket)
        except Exception:
            self.client.create_bucket(Bucket=self.bucket)


class QUICStore(Store):
    """One QUIC connection per call; listing goes through an S3 admin client."""

    def __init__(self, name: str, host: str, port: int, admin: S3Store):
        self.name, self.host, self.port, self.admin = name, host, port, admin

    def _ep(self):
        from nssec.transport.quic import SyncQUICEndpoint
        return SyncQUICEndpoint(self.host, self.port)

    def put(self, key, data):
        with self._ep() as ep:
            ep.put(key, data)

    def get(self, key):
        with self._ep() as ep:
            return ep.get(key)

    def delete(self, key):
        with self._ep() as ep:
            ep.delete(key)

    def list_sizes(self, prefix):
        return self.admin.list_sizes(prefix)

    def ensure(self):
        self.admin.ensure()


def make_stores(cfg: dict, transport: Optional[str] = None, section: str = "csps",
                memory_prefix: str = "") -> list[Store]:
    """Build one Store per provider listed in cfg[section]."""
    transport = transport or cfg.get("transport", "s3")
    stores: list[Store] = []
    for c in cfg[section]:
        if transport == "memory":
            st = MemoryStore(memory_prefix + c["name"])
            st.name = c["name"]
            stores.append(st)
            continue
        cr = credentials(cfg, section, c["name"])
        s3 = S3Store(c["name"], c["s3_url"], c["bucket"], cr["access_key"], cr["secret_key"],
                     c.get("region", "us-east-1"))
        if transport == "quic":
            stores.append(QUICStore(c["name"], cfg["quic_host"], c["quic_port"], s3))
        elif transport in ("s3", "s3-chunked"):
            stores.append(s3)
        else:
            raise ValueError(f"unknown transport {transport!r}")
    return stores


# ---------------------------------------------------------------------------
# NSS-EC client
# ---------------------------------------------------------------------------
@dataclass
class DownloadReport:
    """What a robust download found, for T07-T09 and T11."""
    data: bytes
    share_pair: tuple[int, int]
    shards_used: list[int]
    bad_shards: list[int] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    attempts: int = 1
    version: int = 0
    timings: dict = field(default_factory=dict)


class RecoveryError(RuntimeError):
    """Data cannot be rebuilt from what the available providers returned."""


class NSSClient:
    def __init__(self, stores: list[Store], chunk_size_mb: float = 0.0):
        assert len(stores) == P.NUM_CSP
        self.stores = stores
        self.chunk_size_mb = chunk_size_mb

    # -- object names ------------------------------------------------------
    @staticmethod
    def shard_key(fid, j): return f"{fid}/shard_{j}"
    @staticmethod
    def share_key(fid, i): return f"{fid}/share_{i}"
    @staticmethod
    def keys_key(fid, i): return f"{fid}/keys_for_csp{P.key_bundle_target(i)}"

    def objects_at(self, fid: str, csp: int) -> list[str]:
        return ([self.shard_key(fid, j) for j in P.shards_of(csp)]
                + [self.share_key(fid, csp), self.keys_key(fid, csp)])

    def ensure(self):
        for s in self.stores:
            s.ensure()

    # -- upload ------------------------------------------------------------
    def _csp_objects(self, fid: str, enc: P.EncodeResult, csp: int) -> dict[str, bytes]:
        objs = {self.shard_key(fid, j): enc.shard_nonces[j] + enc.shards[j] for j in P.shards_of(csp)}
        x, y = enc.shamir_shares[csp]
        objs[self.share_key(fid, csp)] = json.dumps({
            "x": x, "y": y, "padding": enc.padding, "size": enc.size_bytes,
            "version": enc.version, "file_mac": enc.file_mac}).encode()
        target = P.key_bundle_target(csp)
        objs[self.keys_key(fid, csp)] = json.dumps(
            {str(j): P.derive_shard_key(enc.master_key, j).hex() for j in P.shards_of(target)}).encode()
        return objs

    def upload(self, fid: str, enc: P.EncodeResult, parallel: bool = True) -> dict:
        def one(csp):
            t = time.perf_counter()
            for k, v in self._csp_objects(fid, enc, csp).items():
                self.stores[csp].put(k, v)
            return time.perf_counter() - t

        timings = {}
        if parallel:
            with concurrent.futures.ThreadPoolExecutor(max_workers=P.NUM_CSP) as ex:
                for csp, dt in enumerate(ex.map(one, range(P.NUM_CSP))):
                    timings[f"csp{csp}_upload_s"] = dt
        else:
            for csp in range(P.NUM_CSP):
                timings[f"csp{csp}_upload_s"] = one(csp)
        return timings

    # -- reading -----------------------------------------------------------
    def read_share(self, fid: str, csp: int) -> dict:
        return json.loads(self.stores[csp].get(self.share_key(fid, csp)))

    def read_shard(self, fid: str, j: int) -> tuple[bytes, bytes]:
        raw = self.stores[P.csp_of_shard(j)].get(self.shard_key(fid, j))
        return raw[:P.NONCE_LEN], raw[P.NONCE_LEN:]

    def fetch_all(self, fid: str, csp: int) -> dict:
        """Everything provider csp holds for fid: the adversary's view in T06."""
        share = self.read_share(fid, csp)
        bundle = json.loads(self.stores[csp].get(self.keys_key(fid, csp)))
        return {
            "csp": csp,
            "shards": {j: self.read_shard(fid, j) for j in P.shards_of(csp)},
            "share": (share["x"], share["y"]),
            "share_meta": share,
            "key_bundle": {int(k): bytes.fromhex(v) for k, v in bundle.items()},
        }

    def download(self, fid: str, available: Optional[list[int]] = None,
                 expected_version: Optional[int] = None) -> DownloadReport:
        """
        Robust download. Reads every shard and share the available providers
        return, then tries share pairs and shard subsets until the file MAC
        verifies. Shards that fail AES-GCM are reported as bad. Raises
        RecoveryError when no combination verifies.
        """
        available = list(range(P.NUM_CSP)) if available is None else list(available)
        t0 = time.perf_counter()
        missing: list[str] = []

        shares: dict[int, dict] = {}
        for c in available:
            try:
                shares[c] = self.read_share(fid, c)
            except Exception:
                missing.append(self.share_key(fid, c))

        shards: dict[int, tuple[bytes, bytes]] = {}

        def get_shard(j):
            try:
                return j, self.read_shard(fid, j)
            except Exception:
                return j, None

        wanted = [j for c in available for j in P.shards_of(c)]
        with concurrent.futures.ThreadPoolExecutor(max_workers=P.NUM_CSP) as ex:
            for j, v in ex.map(get_shard, wanted):
                if v is None:
                    missing.append(self.shard_key(fid, j))
                else:
                    shards[j] = v
        t_fetch = time.perf_counter() - t0

        if len(shares) < P.SHAMIR_K:
            raise RecoveryError(f"only {len(shares)} share(s) available; {P.SHAMIR_K} needed")
        if len(shards) < P.RS_K:
            raise RecoveryError(f"only {len(shards)} shard(s) available; {P.RS_K} needed")

        # Prefer pairs whose metadata agree and carry the expected version.
        pairs = list(itertools.combinations(sorted(shares), P.SHAMIR_K))
        if expected_version is not None:
            pairs = [p for p in pairs if all(shares[c]["version"] == expected_version for c in p)]
        attempts = 0
        for pair in pairs:
            m0, m1 = shares[pair[0]], shares[pair[1]]
            if (m0["file_mac"], m0["padding"], m0["version"]) != (m1["file_mac"], m1["padding"], m1["version"]):
                continue
            attempts += 1
            key = P.shamir_reconstruct_key([(shares[c]["x"], shares[c]["y"]) for c in pair])
            good, bad = {}, []
            for j, (nonce, ct) in sorted(shards.items()):
                try:
                    good[j] = P.decrypt_shard(nonce, ct, key, j)
                except InvalidTag:
                    bad.append(j)
            if len(good) < P.RS_K:
                continue
            idx = sorted(good)[:P.RS_K]
            data = P.rs_decode([good[j] for j in idx], idx, m0["padding"])
            if P.file_mac(key, data) != m0["file_mac"]:
                continue
            return DownloadReport(data=data, share_pair=pair, shards_used=idx, bad_shards=bad,
                                  missing=missing, attempts=attempts, version=m0["version"],
                                  timings={"fetch_s": t_fetch, "total_s": time.perf_counter() - t0})
        raise RecoveryError(f"no share pair and shard set verified (tried {attempts} pair(s))")

    # -- proactive rekeying (T10) -------------------------------------------
    def rekey(self, fid: str) -> dict:
        """
        Replace the master key of a stored file without exposing plaintext at
        any provider: rebuild the old key from two shares, decrypt each shard in
        client memory, re-encrypt under a fresh key, and overwrite shards,
        shares and key bundles everywhere. RS shards are unchanged. Returns
        timings and the new key material for verification.
        """
        t0 = time.perf_counter()
        metas = {c: self.read_share(fid, c) for c in range(P.NUM_CSP)}
        old_key = P.shamir_reconstruct_key([(metas[c]["x"], metas[c]["y"]) for c in (0, 1)])
        new_key = secrets.token_bytes(P.AES_KEY_LEN)
        new_shares = P.shamir_split_key(new_key)
        raw = {j: P.decrypt_shard(*self.read_shard(fid, j), old_key, j) for j in range(P.RS_N)}
        data_len = metas[0]["size"]
        idx = list(range(P.RS_K))
        plain = P.rs_decode([raw[j] for j in idx], idx, metas[0]["padding"])
        enc = P.EncodeResult(
            master_key=new_key, shamir_shares=new_shares, shard_nonces=[None] * P.RS_N,
            shards=[None] * P.RS_N, padding=metas[0]["padding"], file_mac=P.file_mac(new_key, plain),
            file_sha256="", size_bytes=data_len, version=metas[0]["version"] + 1)
        for j in range(P.RS_N):
            enc.shard_nonces[j], enc.shards[j] = P.encrypt_shard(raw[j], new_key, j)
        t_crypto = time.perf_counter() - t0
        self.upload(fid, enc)
        return {"old_key": old_key, "new_key": new_key, "new_shares": new_shares,
                "old_shares": [(metas[c]["x"], metas[c]["y"]) for c in range(P.NUM_CSP)],
                "new_version": enc.version, "crypto_s": t_crypto, "total_s": time.perf_counter() - t0}

    # -- provider replacement (T11) -------------------------------------------
    def regenerate(self, fid: str, lost: int, target: Store) -> dict:
        """
        Rebuild everything provider `lost` stored, using only the other two
        providers, and write it to `target`. The Shamir polynomial is degree 1,
        so two shares fix it and the lost share is its value at x = lost + 1.
        Only ciphertext, a share and a key bundle are written; plaintext stays
        in client memory.
        """
        t0 = time.perf_counter()
        alive = [c for c in range(P.NUM_CSP) if c != lost]
        metas = {c: self.read_share(fid, c) for c in alive}
        pts = [(metas[c]["x"], metas[c]["y"]) for c in alive]
        key = P.shamir_reconstruct_key(pts)
        idx = [j for c in alive for j in P.shards_of(c)]
        raw = [P.decrypt_shard(*self.read_shard(fid, j), key, j) for j in idx]
        plain = P.rs_decode(raw, idx, metas[alive[0]]["padding"])
        all_raw, _ = P.rs_encode(plain)
        (x0, y0), (x1, y1) = pts
        x = lost + 1
        slope = ((y1 - y0) * pow(x1 - x0, P.SHAMIR_PRIME - 2, P.SHAMIR_PRIME)) % P.SHAMIR_PRIME
        y = (y0 + slope * (x - x0)) % P.SHAMIR_PRIME
        meta = dict(metas[alive[0]], x=x, y=y)
        objs = {}
        for j in P.shards_of(lost):
            n, ct = P.encrypt_shard(all_raw[j], key, j)
            objs[self.shard_key(fid, j)] = n + ct
        objs[self.share_key(fid, lost)] = json.dumps(meta).encode()
        objs[self.keys_key(fid, lost)] = json.dumps(
            {str(j): P.derive_shard_key(key, j).hex() for j in P.shards_of(P.key_bundle_target(lost))}).encode()
        for k, v in objs.items():
            target.put(k, v)
        return {"objects": len(objs), "bytes": sum(map(len, objs.values())),
                "written": objs, "total_s": time.perf_counter() - t0}

    # -- chunked -------------------------------------------------------------
    def upload_chunked(self, fid: str, data: bytes, chunk_size_mb: Optional[float] = None,
                       parallel: bool = True) -> dict:
        """Encode and upload chunk by chunk (one master key per chunk)."""
        size = int((chunk_size_mb or self.chunk_size_mb or 4) * 1024 * 1024)
        n = max(1, -(-len(data) // size))
        timings = {"num_chunks": n, "encode_s": 0.0, "upload_s": 0.0}
        for i in range(n):
            t = time.perf_counter()
            enc = P.encode(data[i * size:(i + 1) * size])
            timings["encode_s"] += time.perf_counter() - t
            t = time.perf_counter()
            self.upload(f"{fid}/chunk_{i:05d}", enc, parallel)
            timings["upload_s"] += time.perf_counter() - t
        manifest = json.dumps({"num_chunks": n, "chunk_bytes": size, "size": len(data)}).encode()
        for s in self.stores:
            s.put(f"{fid}/manifest.json", manifest)
        return timings

    def download_chunked(self, fid: str, available: Optional[list[int]] = None) -> bytes:
        available = list(range(P.NUM_CSP)) if available is None else available
        manifest = None
        for c in available:
            try:
                manifest = json.loads(self.stores[c].get(f"{fid}/manifest.json"))
                break
            except Exception:
                continue
        if manifest is None:
            raise RecoveryError("chunk manifest not found")
        return b"".join(self.download(f"{fid}/chunk_{i:05d}", available).data
                        for i in range(manifest["num_chunks"]))

    # -- clean-up and accounting --------------------------------------------
    def delete(self, fid: str) -> None:
        for s in self.stores:
            for k in list(s.list_sizes(f"{fid}/")):
                s.delete(k)

    def stored_bytes(self, fid: str) -> list[int]:
        return [sum(s.list_sizes(f"{fid}/").values()) for s in self.stores]

    def is_empty(self, prefix: str = "") -> bool:
        return all(not s.list_sizes(prefix) for s in self.stores)
