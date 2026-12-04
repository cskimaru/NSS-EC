"""T12 - Storage overhead, measured by listing stored objects. See spec.yaml."""
import os, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from nssec import pipeline as P
from nssec.harness import Run


def one(run, cl, size, rep):
    data = run.payload(size)
    n = len(data)
    fid = run.fid(size, rep)
    cl.upload(fid + "/nssec", P.encode(data))
    per_csp = cl.stored_bytes(fid + "/nssec")
    meta = sum(sum(v for k, v in s.list_sizes(fid + "/nssec/").items() if "/shard_" not in k)
               for s in cl.stores)
    shards, _ = P.rs_encode(data)
    for j, sh in enumerate(shards):
        cl.stores[P.csp_of_shard(j)].put(f"{fid}/rsonly/shard_{j}", sh)
    rs_total = sum(cl.stored_bytes(fid + "/rsonly"))
    key, nonce = os.urandom(32), os.urandom(12)
    cl.stores[0].put(f"{fid}/aesonly/data", nonce + AESGCM(key).encrypt(nonce, data, None))
    aes_total = cl.stored_bytes(fid + "/aesonly")[0]
    cl.delete(fid)
    shard_bytes = [b for b in per_csp]
    return {"original_bytes": n, "per_csp_bytes": per_csp, "nss_ec_bytes": sum(per_csp),
            "nss_ec_ratio": sum(per_csp) / n, "metadata_bytes": meta,
            "rs_only_ratio": rs_total / n, "aes_only_ratio": aes_total / n, "sss_on_data_ratio": 3.0,
            "balance_pct": 100.0 * (max(shard_bytes) - min(shard_bytes)) / max(shard_bytes)}


if __name__ == "__main__":
    run = Run(__file__)
    cl = run.client()
    for size in run.sizes:
        for rep in run.reps:
            r = run.safe(lambda: one(run, cl, size, rep), size_mb=size, rep=rep)
            if "error" not in r:
                print(f"  {size} MB rep {rep}: NSS-EC {r['nss_ec_ratio']:.4f}x  RS {r['rs_only_ratio']:.4f}x  "
                      f"AES {r['aes_only_ratio']:.4f}x  metadata {r['metadata_bytes']} B")
    ok = [t for t in run.trials if "error" not in t]
    large = [t for t in ok if t["size_mb"] >= 100] or ok
    mean = lambda f: sum(t[f] for t in large) / max(1, len(large))
    summary = {"nss_ec_ratio_large": mean("nss_ec_ratio"), "rs_only_ratio_large": mean("rs_only_ratio"),
               "aes_only_ratio_large": mean("aes_only_ratio"),
               "metadata_bytes_max": max((t["metadata_bytes"] for t in ok), default=None)}
    checks = {"overhead_1_5x_within_0_1pct": bool(large) and all(
                  abs(t["nss_ec_ratio"] - 1.5) <= 0.0015 for t in large) or run.dry,
              "metadata_under_2kb": bool(ok) and summary["metadata_bytes_max"] < 2048,
              "providers_balanced_1pct": bool(ok) and all(t["balance_pct"] <= 1.0 for t in ok)}
    run.exit(run.finish(checks, summary, expected_trials=len(run.sizes) * run.n_reps))
