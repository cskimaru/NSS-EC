"""
T16 - Real multi-cloud validation. See spec.yaml.

Needs config/secrets.yaml with keys for the three providers in the
real_cloud section of config/testbed.yaml. In --dry-run it uses memory stores.
"""
import hashlib, statistics, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from cryptography.exceptions import InvalidTag
from nssec import pipeline as P
from nssec.harness import Run


def latency(cl, run):
    out = {}
    for c, st in enumerate(cl.stores):
        ms = []
        for i in range(run.spec["latency_probes"]):
            k = run.fid("probe", c, i) + "/x"
            t = time.perf_counter(); st.put(k, b"x"); st.get(k); ms.append((time.perf_counter() - t) * 500)
            st.delete(k)
        out[st.name] = statistics.median(ms)
    return out


def one(run, cl, size, rep):
    data = run.payload(size)
    enc = P.encode(data)
    fid = run.fid(size, rep)
    t = time.perf_counter(); per = cl.upload(fid, enc); up = time.perf_counter() - t
    t = time.perf_counter(); r = cl.download(fid); down = time.perf_counter() - t
    ok = hashlib.sha256(r.data).hexdigest() == enc.file_sha256
    offline = []
    for off in range(P.NUM_CSP):
        got = cl.download(fid, available=[c for c in range(P.NUM_CSP) if c != off]).data
        offline.append(got == data)
    leaks = 0
    for c in range(P.NUM_CSP):
        v = cl.fetch_all(fid, c)
        for j, (n, ct) in v["shards"].items():
            for k in v["key_bundle"].values():
                try:
                    P.AESGCM(k).decrypt(n, ct, None); leaks += 1
                except InvalidTag:
                    pass
    cl.delete(fid)
    return {"upload_s": up, "download_s": down, "upload_mb_s": size / up, **per,
            "slowest_provider_upload_s": max(per.values()), "verified": ok,
            "offline_recoveries": offline, "single_view_decrypts": leaks,
            "integrity_ok": ok and all(offline)}


if __name__ == "__main__":
    run = Run(__file__)
    cl = run.client(section=run.spec["section"])
    lat = latency(cl, run)
    print(f"  median small-object latency (ms): {lat}")
    for size in run.sizes:
        for rep in run.reps:
            r = run.safe(lambda: one(run, cl, size, rep), size_mb=size, rep=rep)
            if "error" not in r:
                print(f"  {size} MB rep {rep}: up {r['upload_mb_s']:.2f} MB/s  down {r['download_s']:.2f}s  "
                      f"offline ok {sum(r['offline_recoveries'])}/3")
    ok = [t for t in run.trials if "error" not in t]
    summary = {"trials": len(ok), "verified": sum(t["verified"] for t in ok),
               "offline_total": 3 * len(ok), "offline_ok": sum(sum(t["offline_recoveries"]) for t in ok),
               "latency_by_provider": {k: round(v, 1) for k, v in lat.items()}}
    checks = {"all_round_trips_verified": bool(ok) and summary["verified"] == len(ok),
              "all_offline_recoveries_verified": bool(ok) and summary["offline_ok"] == summary["offline_total"],
              "single_view_decrypts_nothing": all(t["single_view_decrypts"] == 0 for t in ok)}
    run.exit(run.finish(checks, summary, expected_trials=len(run.sizes) * run.n_reps))
