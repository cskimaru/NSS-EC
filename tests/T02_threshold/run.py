"""
T02 - Shamir (2,3) threshold, isolated from RS. See spec.yaml.

Each rep encodes one file. k=1: 6 shards (RS met) + 1 share, for each share.
k=2: 6 shards + each pair of shares. k=3: all 9 shards + all shares.
"""
import sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from cryptography.exceptions import InvalidTag
from nssec import pipeline as P
from nssec.harness import Run
from nssec.stats import describe


def attempt(enc, share_ids, csps):
    idx = [j for c in csps for j in P.shards_of(c)][: P.RS_K if len(csps) < 3 else P.RS_N]
    shares = [enc.shamir_shares[i] for i in share_ids]
    t = time.perf_counter()
    err = None
    try:
        P.decode([enc.shards[j] for j in idx], idx, [enc.shard_nonces[j] for j in idx],
                        shares, enc.padding, expected_mac=enc.file_mac)
        ok = True
    except InvalidTag:
        ok, err = False, "InvalidTag"
    except Exception as e:  # noqa: BLE001
        ok, err = False, type(e).__name__
    rec = {"k": len(share_ids), "shares": list(share_ids), "shard_csps": list(csps),
           "success": ok, "error_type": err, "decode_ms": (time.perf_counter() - t) * 1000}
    if len(share_ids) == 1:
        rec["wrong_key_hamming_bits"] = P.hamming_bits(P.shamir_reconstruct_key(shares), enc.master_key)
    return rec


if __name__ == "__main__":
    run = Run(__file__)
    cases = [((s,), (s, (s + 1) % 3)) for s in range(3)] + \
            [(p, p) for p in [(0, 1), (0, 2), (1, 2)]] + [((0, 1, 2), (0, 1, 2))]
    for size in run.sizes:
        for rep in run.reps:
            enc = P.encode(run.payload(size))
            for shares, csps in cases:
                run.safe(lambda: attempt(enc, shares, csps), size_mb=size, rep=rep)
            print(f"  rep {rep}: " + " ".join(f"k{t['k']}={'ok' if t.get('success') else 'x'}"
                                             for t in run.trials[-len(cases):]))
    ok = [t for t in run.trials if "error" not in t]
    by = {k: [t for t in ok if t["k"] == k] for k in (1, 2, 3)}
    ham = [t["wrong_key_hamming_bits"] for t in by[1]]
    summary = {f"k{k}_trials": len(v) for k, v in by.items()}
    summary.update({f"k{k}_success": sum(t["success"] for t in v) for k, v in by.items()})
    summary.update({"k1_hamming_mean": sum(ham) / max(1, len(ham)), "k1_hamming": describe(ham),
                    "k1_error_types": sorted({t["error_type"] for t in by[1]})})
    checks = {
        "k1_never_succeeds": bool(by[1]) and summary["k1_success"] == 0,
        "k2_always_succeeds": bool(by[2]) and summary["k2_success"] == len(by[2]),
        "k3_always_succeeds": bool(by[3]) and summary["k3_success"] == len(by[3]),
        "k1_failures_are_invalid_tag": all(t["error_type"] == "InvalidTag" for t in by[1]),
        "k1_hamming_mean_128_pm_4": bool(ham) and abs(summary["k1_hamming_mean"] - 128) <= 4 or run.dry,
    }
    run.exit(run.finish(checks, summary, expected_trials=len(run.sizes) * run.n_reps * len(cases)))
