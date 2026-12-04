"""
T04 - RS(9,6) exhaustive threshold. See spec.yaml.

Per trial: RS-encode a file in memory, decode from all 84 six-shard subsets
(timed) and all 126 five-shard subsets (zfec called directly, so the library's
own refusal is what is recorded, not a guard in our code).
"""
import hashlib, itertools, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import zfec
from nssec import pipeline as P
from nssec.harness import Run


def one(run, size):
    data = run.payload(size)
    want = hashlib.sha256(data).digest()
    t = time.perf_counter()
    shards, pad = P.rs_encode(data)
    enc_s = time.perf_counter() - t

    times, sys_ms, k6_ok = {}, None, 0
    for combo in itertools.combinations(range(P.RS_N), P.RS_K):
        t = time.perf_counter()
        out = P.rs_decode([shards[j] for j in combo], list(combo), pad)
        ms = (time.perf_counter() - t) * 1000
        k6_ok += hashlib.sha256(out).digest() == want
        times[combo] = ms
        if combo == tuple(range(P.RS_K)):
            sys_ms = ms
    k5_ok, k5_errors = 0, set()
    for combo in itertools.combinations(range(P.RS_N), P.RS_K - 1):
        try:
            blocks = zfec.Decoder(P.RS_K, P.RS_N).decode([shards[j] for j in combo], list(combo))
            k5_ok += hashlib.sha256(b"".join(blocks)[: len(data)]).digest() == want
        except Exception as e:  # noqa: BLE001
            k5_errors.add(type(e).__name__)
    parity = [ms for c, ms in times.items() if any(j >= P.RS_K for j in c)]
    return {"encode_s": enc_s, "encode_throughput_mb_s": size / enc_s,
            "k6_success": k6_ok, "k6_total": len(times),
            "k5_success": k5_ok, "k5_total": 126, "k5_error_types": sorted(k5_errors),
            "decode_mean_ms": sum(times.values()) / len(times),
            "decode_max_ms": max(times.values()), "decode_systematic_ms": sys_ms,
            "decode_parity_mean_ms": sum(parity) / len(parity),
            "threshold_exact": k6_ok == len(times) and k5_ok == 0}


if __name__ == "__main__":
    run = Run(__file__)
    for size in run.sizes:
        for rep in run.reps:
            r = run.safe(lambda: one(run, size), size_mb=size, rep=rep)
            if "error" not in r:
                print(f"  {size} MB rep {rep}: 6-of-9 {r['k6_success']}/84  5-of-9 {r['k5_success']}/126  "
                      f"decode {r['decode_mean_ms']:.1f} ms")
    ok = [t for t in run.trials if "error" not in t]
    summary = {"trials": len(ok),
               "k6_full_pct": 100.0 * sum(t["k6_success"] == 84 for t in ok) / max(1, len(ok)),
               "k5_successes": sum(t["k5_success"] for t in ok), "k5_attempts": 126 * len(ok)}
    checks = {"all_84_valid_subsets_rebuild": bool(ok) and summary["k6_full_pct"] == 100.0,
              "no_5_shard_subset_rebuilds": summary["k5_successes"] == 0}
    run.exit(run.finish(checks, summary, expected_trials=len(run.sizes) * run.n_reps))
