"""
T05 - Ciphertext entropy, chi-square uniformity and single-provider leakage.

Per trial (plaintext kind x size x rep): upload through NSS-EC, then look at
exactly what each provider stores. Control: the same plaintext RS-encoded
without encryption.
"""
import hashlib, json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import numpy as np
from nssec import pipeline as P
from nssec.harness import Run

CHI2_CRIT_1PCT = 310.457   # chi-square, 255 degrees of freedom, p = 0.01


def entropy_chi2(buf: bytes):
    counts = np.bincount(np.frombuffer(buf, dtype=np.uint8), minlength=256).astype(np.float64)
    n = counts.sum()
    p = counts[counts > 0] / n
    expected = n / 256.0
    return float(-(p * np.log2(p)).sum()), float(((counts - expected) ** 2 / expected).sum())


def one(run, cl, kind, size, rep):
    data = run.payload(size, kind)
    sha = hashlib.sha256(data).hexdigest()
    enc = P.encode(data)
    fid = run.fid(kind, size, rep)
    cl.upload(fid, enc)
    ents, chis, leaks = [], [], 0
    for c in range(P.NUM_CSP):
        view = cl.fetch_all(fid, c)
        for j, (nonce, ct) in view["shards"].items():
            e, x = entropy_chi2(ct)
            ents.append(e); chis.append(x)
        blobs = [cl.stores[c].get(k) for k in cl.objects_at(fid, c)]
        leaks += sum(sha.encode() in b or bytes.fromhex(sha) in b for b in blobs)
    share_fields = sorted(json.loads(cl.stores[0].get(cl.share_key(fid, 0))))
    rs_shards, _ = P.rs_encode(data)
    rs_ent = [entropy_chi2(s)[0] for s in rs_shards[: P.RS_K]]
    cl.delete(fid)
    return {"cipher_entropy": ents, "cipher_entropy_min": min(ents), "chi2": chis,
            "chi2_max": max(chis), "chi2_rejections": sum(x > CHI2_CRIT_1PCT for x in chis),
            "rs_only_entropy_min": min(rs_ent), "plaintext_entropy": entropy_chi2(data)[0],
            "hash_leaks": leaks, "share_metadata_fields": share_fields}


if __name__ == "__main__":
    run = Run(__file__)
    cl = run.client()
    kinds = run.spec["plaintexts"]
    for kind in kinds:
        for size in run.sizes:
            for rep in run.reps:
                r = run.safe(lambda: one(run, cl, kind, size, rep), plaintext=kind, size_mb=size, rep=rep)
                if "error" not in r:
                    print(f"  {kind:6} {size} MB rep {rep}: cipher H_min {r['cipher_entropy_min']:.5f}  "
                          f"RS-only H_min {r['rs_only_entropy_min']:.3f}  chi2 rej {r['chi2_rejections']}/9")
    ok = [t for t in run.trials if "error" not in t]
    low = [t for t in ok if t["plaintext"] != "random"]
    shards = sum(len(t["cipher_entropy"]) for t in ok)
    summary = {"shards": shards,
               "cipher_entropy_min": min((t["cipher_entropy_min"] for t in ok), default=None),
               "chi2_rejections": sum(t["chi2_rejections"] for t in ok),
               "rs_only_entropy_max_lowent": max((t["rs_only_entropy_min"] for t in low), default=None),
               "hash_leaks": sum(t["hash_leaks"] for t in ok)}
    checks = {"cipher_entropy_above_7_99": bool(ok) and summary["cipher_entropy_min"] > 7.99,
              "chi2_rejections_at_most_2pct": shards > 0 and summary["chi2_rejections"] <= max(1, 0.02 * shards),
              "rs_only_control_low_entropy": bool(low) and summary["rs_only_entropy_max_lowent"] < 7.0,
              "no_confirmation_of_file_leak": summary["hash_leaks"] == 0}
    run.exit(run.finish(checks, summary, expected_trials=len(kinds) * len(run.sizes) * run.n_reps))
