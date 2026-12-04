"""
T06 - Adversary model. See spec.yaml.

Per trial: upload one file, then for each provider take everything it stores
and try every reconstruction an adversary could attempt:
  a1 every held AES key on every stored shard
  a2 the single Shamir share as a master key on every stored shard
  a3 RS decode of whatever could be decrypted (needs 6 shards)
Then each pair of providers (designed threshold), then brute force of the
second share over GF(2^521 - 1).
"""
import secrets, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from nssec import pipeline as P
from nssec.harness import Run


def try_key(key, nonce, ct):
    try:
        return AESGCM(key).decrypt(nonce, ct, None)
    except InvalidTag:
        return None


def single(view):
    decrypted = {}
    a1 = 0
    for j, (n, ct) in view["shards"].items():
        for k in view["key_bundle"].values():
            pt = try_key(k, n, ct)
            if pt is not None:
                a1 += 1; decrypted[j] = pt
    guess = P.shamir_reconstruct_key([view["share"]])
    a2 = 0
    for j, (n, ct) in view["shards"].items():
        if try_key(P.derive_shard_key(guess, j), n, ct) is not None or try_key(guess, n, ct) is not None:
            a2 += 1
    a3 = len(decrypted) >= P.RS_K
    return {"a1_key_bundle_decrypts": a1, "a2_single_share_decrypts": a2,
            "a3_rs_possible": a3, "breach": bool(a1 or a2 or a3)}


def pair(cl, fid, c0, c1, data):
    v0, v1 = cl.fetch_all(fid, c0), cl.fetch_all(fid, c1)
    key = P.shamir_reconstruct_key([v0["share"], v1["share"]])
    shards = {**v0["shards"], **v1["shards"]}
    idx = sorted(shards)[: P.RS_K]
    try:
        out = P.rs_decode([P.decrypt_shard(*shards[j], key, j) for j in idx], idx,
                          v0["share_meta"]["padding"])
        return out == data
    except Exception:  # noqa: BLE001
        return False


def brute(view, n):
    nonce, ct = view["shards"][min(view["shards"])]
    j = min(view["shards"])
    hits = 0
    for _ in range(n):
        fake = (secrets.randbelow(P.SHAMIR_PRIME - 1) + 1, secrets.randbelow(P.SHAMIR_PRIME))
        if fake[0] == view["share"][0]:
            continue
        if try_key(P.derive_shard_key(P.shamir_reconstruct_key([view["share"], fake]), j), nonce, ct) is not None:
            hits += 1
    return hits


def one(run, cl, size, rep):
    data = run.payload(size)
    enc = P.encode(data)
    fid = run.fid(size, rep)
    cl.upload(fid, enc)
    t = time.perf_counter()
    singles = {c: single(cl.fetch_all(fid, c)) for c in range(P.NUM_CSP)}
    pairs = {f"{a}+{b}": pair(cl, fid, a, b, data) for a, b in [(0, 1), (0, 2), (1, 2)]}
    n = run.spec["brute_force_candidates"]
    hits = brute(cl.fetch_all(fid, 0), n)
    cl.delete(fid)
    return {"single": singles, "pairs": pairs, "brute_attempts": n, "brute_successes": hits,
            "single_breaches": sum(v["breach"] for v in singles.values()),
            "pair_successes": sum(pairs.values()), "attack_s": time.perf_counter() - t}


if __name__ == "__main__":
    run = Run(__file__)
    cl = run.client()
    for size in run.sizes:
        for rep in run.reps:
            r = run.safe(lambda: one(run, cl, size, rep), size_mb=size, rep=rep)
            if "error" not in r:
                print(f"  {size} MB rep {rep}: single-provider breaches {r['single_breaches']}/3  "
                      f"pairs {r['pair_successes']}/3  brute {r['brute_successes']}/{r['brute_attempts']}")
    ok = [t for t in run.trials if "error" not in t]
    summary = {"single_attacks": 3 * len(ok), "single_breaches": sum(t["single_breaches"] for t in ok),
               "pair_attacks": 3 * len(ok), "pair_successes": sum(t["pair_successes"] for t in ok),
               "brute_attempts": sum(t["brute_attempts"] for t in ok),
               "brute_successes": sum(t["brute_successes"] for t in ok)}
    checks = {"no_single_provider_breach": bool(ok) and summary["single_breaches"] == 0,
              "pairs_recover_by_design": bool(ok) and summary["pair_successes"] == summary["pair_attacks"],
              "no_brute_force_success": summary["brute_successes"] == 0}
    run.exit(run.finish(checks, summary, expected_trials=len(run.sizes) * run.n_reps))
