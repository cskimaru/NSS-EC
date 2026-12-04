"""T08 - Cascading failure in every order. See spec.yaml."""
import itertools, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from nssec import pipeline as P
from nssec.harness import Run
from nssec.storage import RecoveryError


def one(run, cl, size, rep):
    data = run.payload(size)
    enc = P.encode(data)
    fid = run.fid(size, rep)
    cl.upload(fid, enc)
    out = []
    for order in itertools.permutations(range(P.NUM_CSP)):
        for n_failed in (1, 2, 3):
            avail = [c for c in range(P.NUM_CSP) if c not in order[:n_failed]]
            t = time.perf_counter()
            try:
                got = cl.download(fid, available=avail).data
                outcome = "recovered" if got == data else "silent_corruption"
            except RecoveryError:
                outcome = "loss_reported"
            out.append({"size_mb": size, "rep": rep, "order": list(order), "failed_count": n_failed,
                        "available": avail, "outcome": outcome,
                        "detect_ms": (time.perf_counter() - t) * 1000,
                        "correct": outcome == ("recovered" if n_failed == 1 else "loss_reported")})
    cl.delete(fid)
    return out


if __name__ == "__main__":
    run = Run(__file__)
    cl = run.client()
    for size in run.sizes:
        for rep in run.reps:
            try:
                rows = one(run, cl, size, rep)
                for r in rows:
                    run.trial(r)
                print(f"  {size} MB rep {rep}: {sum(r['correct'] for r in rows)}/{len(rows)} correct outcomes")
            except Exception as e:  # noqa: BLE001
                run.error(e, size_mb=size, rep=rep)
    ok = [t for t in run.trials if "error" not in t]
    a1 = [t for t in ok if t["failed_count"] == 1]
    a23 = [t for t in ok if t["failed_count"] > 1]
    summary = {"after1": len(a1), "after1_ok": sum(t["outcome"] == "recovered" for t in a1),
               "after23": len(a23), "after23_detected": sum(t["outcome"] == "loss_reported" for t in a23),
               "silent": sum(t["outcome"] == "silent_corruption" for t in ok)}
    checks = {"one_failure_always_recovered": bool(a1) and summary["after1_ok"] == len(a1),
              "two_plus_failures_always_reported": bool(a23) and summary["after23_detected"] == len(a23),
              "no_silent_corruption": summary["silent"] == 0}
    run.exit(run.finish(checks, summary, expected_trials=len(run.sizes) * run.n_reps * 18))
