"""
T03 - Tamper detection on every shard position. See spec.yaml.

Per trial: upload one file; for each shard j flip one random byte of the stored
object (ciphertext or GCM tag, never the nonce prefix), run a robust download,
check that exactly shard j is flagged and the file still verifies, then restore.
"""
import secrets, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from nssec import pipeline as P
from nssec.harness import Run


def tamper_all(run, cl, size, rep):
    data = run.payload(size)
    enc = P.encode(data)
    fid = run.fid(size, rep)
    cl.upload(fid, enc)
    out = []
    for j in range(P.RS_N):
        store, key = cl.stores[P.csp_of_shard(j)], cl.shard_key(fid, j)
        original = store.get(key)
        pos = P.NONCE_LEN + secrets.randbelow(len(original) - P.NONCE_LEN)
        bad = bytearray(original); bad[pos] ^= 1 << secrets.randbelow(8)
        store.put(key, bytes(bad))
        t = time.perf_counter()
        try:
            rep_ = cl.download(fid)
            flagged, recovered = rep_.bad_shards, rep_.data == data
        except Exception as e:  # noqa: BLE001
            flagged, recovered = [f"error:{type(e).__name__}"], False
        store.put(key, original)
        out.append({"size_mb": size, "rep": rep, "tampered_shard": j, "byte_pos": pos,
                    "in_tag": pos >= len(original) - P.TAG_LEN, "flagged": flagged,
                    "detected": j in flagged, "false_positive": any(f != j for f in flagged),
                    "recovered": recovered, "integrity_ok": recovered,
                    "download_s": time.perf_counter() - t})
    cl.delete(fid)
    return out


if __name__ == "__main__":
    run = Run(__file__)
    cl = run.client()
    for size in run.sizes:
        for rep in run.reps:
            try:
                for r in tamper_all(run, cl, size, rep):
                    run.trial(r)
                last = run.trials[-P.RS_N:]
                print(f"  {size} MB rep {rep}: detected {sum(t['detected'] for t in last)}/9")
            except Exception as e:  # noqa: BLE001
                run.error(e, size_mb=size, rep=rep)
    ok = [t for t in run.trials if "error" not in t]
    summary = {"tamper_tests": len(ok), "detected": sum(t["detected"] for t in ok),
               "recovered": sum(t["recovered"] for t in ok),
               "false_positives": sum(t["false_positive"] for t in ok),
               "tag_region_tests": sum(t["in_tag"] for t in ok)}
    checks = {"all_detected": bool(ok) and summary["detected"] == len(ok),
              "all_recovered": bool(ok) and summary["recovered"] == len(ok),
              "no_false_positives": summary["false_positives"] == 0}
    run.exit(run.finish(checks, summary, expected_trials=len(run.sizes) * run.n_reps * P.RS_N))
