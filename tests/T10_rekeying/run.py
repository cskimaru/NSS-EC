"""T10 - Proactive rekeying. See spec.yaml."""
import itertools, json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from cryptography.exceptions import InvalidTag
from nssec import pipeline as P
from nssec.harness import Run


def decrypts(key, nonce, ct, j):
    try:
        P.decrypt_shard(nonce, ct, key, j); return True
    except InvalidTag:
        return False


def one(run, cl, size, rep):
    data = run.payload(size)
    fid = run.fid(size, rep)
    cl.upload(fid, P.encode(data))
    old_bundles = {c: json.loads(cl.stores[c].get(cl.keys_key(fid, c))) for c in range(P.NUM_CSP)}
    rk = cl.rekey(fid)
    new_shards = {j: cl.read_shard(fid, j) for j in range(P.RS_N)}
    old, new = rk["old_shares"], rk["new_shares"]
    combos = [("old", [old[a], old[b]]) for a, b in itertools.combinations(range(3), 2)]
    combos += [("mixed", [old[a], new[b]]) for a in range(3) for b in range(3) if a != b]
    hits = {"old": 0, "mixed": 0, "bundle": 0}
    attempts = {"old": 0, "mixed": 0, "bundle": 0}
    for label, shares in combos:
        key = P.shamir_reconstruct_key(shares)
        for j, (n, ct) in new_shards.items():
            attempts[label] += 1
            hits[label] += decrypts(key, n, ct, j)
    for bundle in old_bundles.values():
        for j, hexkey in bundle.items():
            n, ct = new_shards[int(j)]
            attempts["bundle"] += 1
            try:
                P.AESGCM(bytes.fromhex(hexkey)).decrypt(n, ct, None); hits["bundle"] += 1
            except InvalidTag:
                pass
    got = cl.download(fid)
    ok = got.data == data and got.version == 2
    cl.delete(fid)
    return {"rekey_s": rk["total_s"], "rekey_crypto_s": rk["crypto_s"], "hits": hits,
            "attempts": attempts, "new_key_differs": rk["new_key"] != rk["old_key"],
            "new_shares_rebuild": ok, "integrity_ok": ok}


if __name__ == "__main__":
    run = Run(__file__)
    cl = run.client()
    for size in run.sizes:
        for rep in run.reps:
            r = run.safe(lambda: one(run, cl, size, rep), size_mb=size, rep=rep)
            if "error" not in r:
                print(f"  {size} MB rep {rep}: old {r['hits']['old']}  mixed {r['hits']['mixed']}  "
                      f"bundle {r['hits']['bundle']}  new {'ok' if r['new_shares_rebuild'] else 'FAIL'}  {r['rekey_s']:.2f}s")
    ok = [t for t in run.trials if "error" not in t]
    tot = lambda k, f: sum(t[f][k] for t in ok)
    summary = {"trials": len(ok), "new_ok": sum(t["new_shares_rebuild"] for t in ok),
               "old_material_successes": sum(tot(k, "hits") for k in ("old", "mixed", "bundle")),
               "old_material_attempts": sum(tot(k, "attempts") for k in ("old", "mixed", "bundle")),
               **{f"{k}_successes": tot(k, "hits") for k in ("old", "mixed", "bundle")}}
    checks = {"old_pairs_blocked": bool(ok) and summary["old_successes"] == 0,
              "mixed_pairs_blocked": bool(ok) and summary["mixed_successes"] == 0,
              "old_bundles_blocked": bool(ok) and summary["bundle_successes"] == 0,
              "new_shares_rebuild_100pct": bool(ok) and summary["new_ok"] == len(ok)}
    run.exit(run.finish(checks, summary, expected_trials=len(run.sizes) * run.n_reps))
