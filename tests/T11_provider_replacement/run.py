"""T11 - Provider replacement: copy and regenerate. See spec.yaml."""
import sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from cryptography.exceptions import InvalidTag
from nssec import pipeline as P
from nssec.harness import Run
from nssec.storage import NSSClient


def one(run, cl, repl, size, rep, mode):
    lost = run.spec["replaced_provider"]
    data = run.payload(size)
    sample = data[len(data) // 2: len(data) // 2 + 64]
    fid = run.fid(size, rep, mode)
    cl.upload(fid, P.encode(data))
    retired_share = (cl.read_share(fid, lost)["x"], cl.read_share(fid, lost)["y"])
    t = time.perf_counter()
    if mode == "copy":
        written = {k: cl.stores[lost].get(k) for k in cl.objects_at(fid, lost)}
        for k, v in written.items():
            repl.put(k, v)
    else:
        written = cl.regenerate(fid, lost, repl)["written"]
    replace_s = time.perf_counter() - t
    stores = list(cl.stores); stores[lost] = repl
    new = NSSClient(stores)
    retired_hits = None
    if mode == "regenerate_rekey":
        rk = new.rekey(fid)
        retired_hits = 0
        for s in rk["new_shares"]:
            if s[0] == retired_share[0]:
                continue
            key = P.shamir_reconstruct_key([retired_share, s])
            for j in range(P.RS_N):
                try:
                    P.decrypt_shard(*new.read_shard(fid, j), key, j); retired_hits += 1
                except InvalidTag:
                    pass
    pairs_ok = 0
    for other in [c for c in range(P.NUM_CSP) if c != lost]:
        pairs_ok += new.download(fid, available=[other, lost]).data == data
    hits = sum(sample in v for v in written.values())
    for k in new.objects_at(fid, lost):
        repl.delete(k)
    cl.delete(fid)
    ok = pairs_ok == 2
    return {"replace_s": replace_s, "objects_written": len(written), "pairs_ok": pairs_ok,
            "plaintext_hits": hits, "retired_share_hits": retired_hits,
            "replacement_works": ok, "integrity_ok": ok}


if __name__ == "__main__":
    run = Run(__file__)
    cl = run.client()
    repl = run.extra_store(run.spec["replacement_bucket"], run.spec["replaced_provider"])
    modes = ["copy", "regenerate", "regenerate_rekey"]
    for mode in modes:
        for size in run.sizes:
            for rep in run.reps:
                r = run.safe(lambda: one(run, cl, repl, size, rep, mode), mode=mode, size_mb=size, rep=rep)
                if "error" not in r:
                    print(f"  {mode:16} {size} MB rep {rep}: pairs {r['pairs_ok']}/2  plaintext hits {r['plaintext_hits']}"
                          + (f"  retired-share hits {r['retired_share_hits']}" if r["retired_share_hits"] is not None else ""))
    ok = [t for t in run.trials if "error" not in t]
    rk = [t for t in ok if t["mode"] == "regenerate_rekey"]
    summary = {"trials": len(ok), "ok": sum(t["replacement_works"] for t in ok),
               "plaintext_hits": sum(t["plaintext_hits"] for t in ok),
               "retired_share_hits": sum(t["retired_share_hits"] for t in rk)}
    checks = {"replacement_works_100pct": bool(ok) and summary["ok"] == len(ok),
              "no_plaintext_at_replacement": summary["plaintext_hits"] == 0,
              "retired_share_useless_after_rekey": bool(rk) and summary["retired_share_hits"] == 0}
    run.exit(run.finish(checks, summary, expected_trials=len(modes) * len(run.sizes) * run.n_reps))
