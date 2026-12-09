"""
T01 (real placement) — key placement verified on what the CSPs actually store.

The in-memory T01 (run.py) reproduces the placement rule in the test. This
variant calls the real upload_file(), then reads back what each CSP's bucket
holds and works only from that:

  1. Key bundle at CSP i (object keys_for_csp{(i+1)%3}, read from CSP i's bucket).
  2. SAME-CSP: CSP i tries to decrypt its OWN shards (read from its bucket) with
     the keys found in its bucket. AES-GCM must raise InvalidTag.
  3. CROSS-CSP: the same keys must decrypt CSP (i+1)%3's shards (read from that
     CSP's bucket). Must succeed.
  4. Absence check: CSP i's bucket must NOT contain keys_for_csp{i}.
  5. Hamming distance (bits) between the keys CSP i holds (from its bucket) and
     the keys it needs for its own shards (derived from the master key, which
     only the test knows): 9 pairs per CSP, 27 per trial.

Throughput: encode_throughput_mb_s is client CPU (in RAM); upload_throughput_mb_s is the
network + MinIO leg. They are recorded separately and never combined.

Run:  python3 -m tests.T01_key_placement.run_real [--sizes 100 500] [--reps 5]
Saves results/T01_key_placement/run_03.json (override with --run-number).

Author: Noah Kimaru | Kyoto Institute of Technology | 2026
"""
import sys, os, json, secrets, argparse, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../.."))

from core.nss_ec_parallel import encode_parallel
from core.nss_ec import encode, derive_shard_key, NUM_CSP, SHARDS_PER_CSP, NONCE_LEN
from core.cloud_client import upload_file, ensure_buckets, ENDPOINTS, download_object, delete_file_objects
from core.results import save
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def ham(a: bytes, b: bytes) -> int:
    return bin(int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).count("1")


def try_decrypt(blob: bytes, key: bytes) -> bool:
    try:
        AESGCM(key).decrypt(blob[:NONCE_LEN], blob[NONCE_LEN:], None)
        return True
    except InvalidTag:
        return False


def exists(csp: int, key: str) -> bool:
    try:
        download_object(ENDPOINTS[csp], key)
        return True
    except Exception:
        return False


ENCODER = "default"


def run_one(size_mb: int, rep: int) -> dict:
    data = secrets.token_bytes(size_mb * 1024 * 1024)
    t0 = time.perf_counter()
    enc = encode_parallel(data) if ENCODER == "parallel" else encode(data)
    encode_s = time.perf_counter() - t0          # client CPU, in RAM
    fid = f"t01real-{size_mb}mb-r{rep}"
    t1 = time.perf_counter()
    upload_file(fid, enc, parallel=True)          # 3 CSPs in parallel over QUIC
    upload_s = time.perf_counter() - t1           # network + MinIO
    same_fail = cross_ok = absent_ok = 0
    dists, per_csp = [], {}
    try:
        for i in range(NUM_CSP):
            nxt = (i + 1) % NUM_CSP
            held = {int(k): bytes.fromhex(v)
                    for k, v in json.loads(download_object(ENDPOINTS[i], f"{fid}/keys_for_csp{nxt}")).items()}
            own = {s: download_object(ENDPOINTS[i], f"{fid}/shard_{s}")
                   for s in range(i * SHARDS_PER_CSP, (i + 1) * SHARDS_PER_CSP)}
            nxt_sh = {s: download_object(ENDPOINTS[nxt], f"{fid}/shard_{s}")
                      for s in range(nxt * SHARDS_PER_CSP, (nxt + 1) * SHARDS_PER_CSP)}
            # same-CSP: every held key against every own shard (9 attempts), none may succeed
            for s, blob in own.items():
                for k in held.values():
                    if not try_decrypt(blob, k):
                        same_fail += 1
            # cross-CSP: each held key decrypts its matching shard of the next CSP
            for s, blob in nxt_sh.items():
                if try_decrypt(blob, held[s]):
                    cross_ok += 1
            # absence: CSP i's bucket has no bundle for its own shards
            if not exists(i, f"{fid}/keys_for_csp{i}"):
                absent_ok += 1
            needed = [derive_shard_key(enc.master_key, s) for s in own]
            d = [ham(h, n) for h in held.values() for n in needed]
            dists += d
            per_csp[i] = {"hamming_mean": round(sum(d) / len(d), 2), "hamming_min": min(d)}
    finally:
        try:
            delete_file_objects(fid)
        except Exception:
            pass
    return {"size_mb": size_mb, "rep": rep, "encode_s": round(encode_s, 3),
            "encode_throughput_mb_s": round(size_mb / encode_s, 2),
            "upload_s": round(upload_s, 3), "upload_throughput_mb_s": round(size_mb / upload_s, 2),
            "same_csp_failures": same_fail, "same_csp_checks": 27,
            "cross_csp_successes": cross_ok, "cross_csp_checks": 9, "own_bundle_absent": absent_ok,
            "hamming_mean": round(sum(dists) / len(dists), 2), "hamming_min": min(dists),
            "hamming_max": max(dists), "pairs": len(dists), "per_csp": per_csp,
            "placement_holds": same_fail == 27 and cross_ok == 9 and absent_ok == 3}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--sizes", type=int, nargs="+", default=[100, 500])
    ap.add_argument("--reps", type=int, default=5)
    ap.add_argument("--run-number", type=int, default=3)
    ap.add_argument("--encoder", choices=["default", "parallel"], default="parallel")
    a = ap.parse_args()
    ENCODER = a.encoder
    ensure_buckets()
    recs = []
    for sz in a.sizes:
        for r in range(1, a.reps + 1):
            x = run_one(sz, r)
            recs.append(x)
            print(f"T01-REAL | {sz} MB | rep {r}/{a.reps} | same-CSP fail {x['same_csp_failures']}/27 "
                  f"cross ok {x['cross_csp_successes']}/9 absent {x['own_bundle_absent']}/3 "
                  f"hamming mean {x['hamming_mean']} min {x['hamming_min']} | encode {x['encode_throughput_mb_s']} MB/s (CPU) upload {x['upload_throughput_mb_s']} MB/s (network) | "
                  f"{'HOLDS' if x['placement_holds'] else 'VIOLATED'}")
    allp = sum(x["pairs"] for x in recs)
    save("T01_key_placement", a.run_number, {
        "mode": "real_placement_read_back_from_buckets", "encoder": a.encoder, "measurements": recs,
        "total_trials": len(recs), "placement_hold_pct": round(100 * sum(x["placement_holds"] for x in recs) / len(recs), 2),
        "global_hamming_mean": round(sum(x["hamming_mean"] * x["pairs"] for x in recs) / allp, 2),
        "global_hamming_min": min(x["hamming_min"] for x in recs), "global_pairs": allp,
        "note": "upload_file() was called; all keys and shards were read back from the CSP buckets."})
    print(f"\nT01-REAL complete: {sum(x['placement_holds'] for x in recs)}/{len(recs)} trials hold")
