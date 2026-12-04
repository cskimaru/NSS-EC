"""T07 - Recovery with each single provider offline. See spec.yaml."""
import hashlib, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from nssec import pipeline as P
from nssec.harness import Run


def one(run, cl, size, rep):
    data = run.payload(size)
    enc = P.encode(data)
    fid = run.fid(size, rep)
    cl.upload(fid, enc)
    t = time.perf_counter(); cl.download(fid); normal = time.perf_counter() - t
    out = []
    for off in range(P.NUM_CSP):
        avail = [c for c in range(P.NUM_CSP) if c != off]
        t = time.perf_counter()
        rep_ = cl.download(fid, available=avail)
        dt = time.perf_counter() - t
        ok = hashlib.sha256(rep_.data).hexdigest() == enc.file_sha256
        out.append({"size_mb": size, "rep": rep, "offline_csp": off, "available": avail,
                    "download_s": dt, "normal_download_s": normal,
                    "recovery_vs_normal_pct": 100.0 * (dt - normal) / normal,
                    "share_pair": rep_.share_pair, "shards_used": rep_.shards_used,
                    "recovered": ok, "integrity_ok": ok})
    cl.delete(fid)
    return out


if __name__ == "__main__":
    run = Run(__file__)
    run.shape_network()
    cl = run.client()
    for size in run.sizes:
        for rep in run.reps:
            try:
                for r in one(run, cl, size, rep):
                    run.trial(r)
                print(f"  {size} MB rep {rep}: " + "  ".join(
                    f"CSP{t['offline_csp']} off {'ok' if t['recovered'] else 'FAIL'} {t['download_s']:.2f}s"
                    for t in run.trials[-3:]))
            except Exception as e:  # noqa: BLE001
                run.error(e, size_mb=size, rep=rep)
    run.clear_network()
    ok = [t for t in run.trials if "error" not in t]
    summary = {"trials": len(ok), "recovered": sum(t["recovered"] for t in ok),
               "recovery_vs_normal_mean": sum(t["recovery_vs_normal_pct"] for t in ok) / max(1, len(ok))}
    checks = {"all_single_failures_recovered": bool(ok) and summary["recovered"] == len(ok),
              "all_three_providers_tested": {t["offline_csp"] for t in ok} == {0, 1, 2}}
    run.exit(run.finish(checks, summary, expected_trials=len(run.sizes) * run.n_reps * P.NUM_CSP))
