"""
T01 - Full-rotation key placement (sovereignty proof). See spec.yaml.

Per trial: encode a file, build the key bundle each provider stores, then
  (a) measure the Hamming distance between every key a provider HOLDS and every
      key it NEEDS for its own shards (3 providers x 3 x 3 = 27 pairs), and
  (b) try every held key on the provider's own shards (must fail, 9 checks) and
      on the shards it was placed for (must succeed, 9 checks).
"""
import sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from cryptography.exceptions import InvalidTag
from nssec import pipeline as P
from nssec.harness import Run
from nssec.stats import describe


def held_keys(enc, csp):
    return {j: P.derive_shard_key(enc.master_key, j) for j in P.shards_of(P.key_bundle_target(csp))}


def one(run, size_mb):
    data = run.payload(size_mb)
    t = time.perf_counter()
    enc = P.encode(data)
    enc_s = time.perf_counter() - t

    held = {c: held_keys(enc, c) for c in range(P.NUM_CSP)}
    dists = []
    for c in range(P.NUM_CSP):
        needed = {j: P.derive_shard_key(enc.master_key, j) for j in P.shards_of(c)}
        dists += [P.hamming_bits(h, n) for h in held[c].values() for n in needed.values()]

    t = time.perf_counter()
    same_fail = cross_ok = 0
    for c in range(P.NUM_CSP):
        for j in P.shards_of(c):                       # own shards, every held key
            for k in held[c].values():
                try:
                    P.AESGCM(k).decrypt(enc.shard_nonces[j], enc.shards[j], None)
                except InvalidTag:
                    same_fail += 1
        for j, k in held[c].items():                   # intended shards
            try:
                P.AESGCM(k).decrypt(enc.shard_nonces[j], enc.shards[j], None)
                cross_ok += 1
            except InvalidTag:
                pass
    check_ms = (time.perf_counter() - t) * 1000
    same_total = P.NUM_CSP * P.SHARDS_PER_CSP * P.SHARDS_PER_CSP
    return {
        "hamming_mean_bits": sum(dists) / len(dists), "hamming_min_bits": min(dists),
        "hamming_max_bits": max(dists), "hamming_pairs": len(dists), "hamming_all": dists,
        "encode_s": enc_s, "encode_throughput_mb_s": size_mb / enc_s, "key_check_ms": check_ms,
        "same_csp_failures": same_fail, "same_csp_checks": same_total,
        "cross_csp_successes": cross_ok, "cross_csp_checks": P.RS_N,
        "placement_rule_holds": same_fail == same_total and cross_ok == P.RS_N,
    }


if __name__ == "__main__":
    run = Run(__file__)
    for size in run.sizes:
        for rep in run.reps:
            r = run.safe(lambda: one(run, size), size_mb=size, rep=rep)
            if "error" not in r:
                print(f"  {size} MB rep {rep}: hamming {r['hamming_mean_bits']:.1f} "
                      f"(min {r['hamming_min_bits']})  rule {'HOLDS' if r['placement_rule_holds'] else 'VIOLATED'}")
    ok = [t for t in run.trials if "error" not in t]
    all_d = [d for t in ok for d in t["hamming_all"]]
    summary = {
        "trials": len(ok),
        "placement_rule_hold_pct": 100.0 * sum(t["placement_rule_holds"] for t in ok) / max(1, len(ok)),
        "hamming_mean": sum(all_d) / max(1, len(all_d)), "hamming_min": min(all_d, default=None),
        "pairs": len(all_d), "hamming": describe(all_d),
    }
    checks = {
        "placement_rule_100pct": bool(ok) and summary["placement_rule_hold_pct"] == 100.0,
        "hamming_min_above_64": bool(all_d) and summary["hamming_min"] > 64,
        "hamming_mean_128_pm_2": bool(all_d) and abs(summary["hamming_mean"] - 128) <= 2,
    }
    run.exit(run.finish(checks, summary, expected_trials=len(run.sizes) * run.n_reps))
