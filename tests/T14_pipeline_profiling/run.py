"""T14 - Stage timing, memory, parallel vs sequential upload. See spec.yaml."""
import hashlib, sys, time, tracemalloc
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from nssec import pipeline as P
from nssec.harness import Run


def one(run, cl, size, rep, parallel):
    data = run.payload(size)
    enc = P.encode(data, profile=True)
    fid = run.fid(size, rep, "par" if parallel else "seq")
    t = time.perf_counter(); per = cl.upload(fid, enc, parallel=parallel); up = time.perf_counter() - t
    tracemalloc.start()
    t = time.perf_counter(); r = cl.download(fid); down = time.perf_counter() - t
    dec_peak = tracemalloc.get_traced_memory()[1] / 2**20; tracemalloc.stop()
    cl.delete(fid)
    ok = hashlib.sha256(r.data).hexdigest() == enc.file_sha256
    return {**{k: v for k, v in enc.timings.items()}, "encode_peak_mb": enc.memory_peak_mb,
            "upload_s": up, **per, "download_s": down, "download_fetch_s": r.timings["fetch_s"],
            "decode_peak_mb": dec_peak, "end_to_end_mb_s": size / (enc.timings["total_encode_ms"] / 1000 + up),
            "integrity_ok": ok}


if __name__ == "__main__":
    run = Run(__file__)
    run.shape_network()
    cl = run.client()
    for size in run.sizes:
        run.warmup(lambda: one(run, cl, size, 0, True))
        for rep in run.reps:
            for mode, par in (("parallel", True), ("sequential", False)):
                r = run.safe(lambda: one(run, cl, size, rep, par), mode=mode, size_mb=size, rep=rep)
            print(f"  {size} MB rep {rep}: " + "  ".join(
                f"{t['mode']} {t.get('end_to_end_mb_s', 0):.1f} MB/s" for t in run.trials[-2:]))
    run.clear_network()
    ok = [t for t in run.trials if "error" not in t]
    m = lambda mode, f: sum(t[f] for t in ok if t["mode"] == mode) / max(1, sum(t["mode"] == mode for t in ok))
    summary = {"parallel_speedup": m("sequential", "upload_s") / m("parallel", "upload_s") if ok else None,
               "shamir_ms_mean": sum(t["shamir_split_ms"] for t in ok) / max(1, len(ok)),
               "rs_ms_per_100mb": sum(t["rs_encode_ms"] / t["size_mb"] * 100 for t in ok) / max(1, len(ok))}
    checks = {"all_round_trips_verified": bool(ok) and all(t["integrity_ok"] for t in ok)}
    run.exit(run.finish(checks, summary, expected_trials=len(run.sizes) * run.n_reps * 2))
