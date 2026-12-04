"""
T09 - Malicious and stale provider responses. See spec.yaml.

Scenarios, each applied to provider c = 0, 1, 2 on a fresh upload:
  corrupt_shards  c's 3 shards have one byte flipped
  corrupt_share   c's Shamir share y-value is changed
  rollback_one    c replays all its objects from version 1 after version 2 was written
  missing         c lost all objects for the file
and once per trial:
  rollback_two    providers 0 and 1 both replay version 1 (consistent stale state)
"""
import json, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from nssec import pipeline as P
from nssec.harness import Run
from nssec.storage import RecoveryError


def write(cl, fid, enc, csps=range(P.NUM_CSP)):
    for c in csps:
        for k, v in cl._csp_objects(fid, enc, c).items():
            cl.stores[c].put(k, v)


def corrupt_shards(cl, fid, c, v1):
    for j in P.shards_of(c):
        k = cl.shard_key(fid, j); b = bytearray(cl.stores[c].get(k)); b[-1] ^= 0x01
        cl.stores[c].put(k, bytes(b))


def corrupt_share(cl, fid, c, v1):
    k = cl.share_key(fid, c); m = json.loads(cl.stores[c].get(k))
    m["y"] = (m["y"] + 1) % P.SHAMIR_PRIME
    cl.stores[c].put(k, json.dumps(m).encode())


def rollback_one(cl, fid, c, v1):
    write(cl, fid, v1, [c])


def missing(cl, fid, c, v1):
    for k in cl.objects_at(fid, c):
        cl.stores[c].delete(k)


SCENARIOS = {"corrupt_shards": corrupt_shards, "corrupt_share": corrupt_share,
             "rollback_one": rollback_one, "missing": missing}


def attempt(cl, fid, v2, expected_version):
    t = time.perf_counter()
    try:
        r = cl.download(fid, expected_version=expected_version)
        return {"outcome": "current" if r.version == v2.version else "stale",
                "bad_shards": r.bad_shards, "share_pair": list(r.share_pair), "attempts": r.attempts,
                "missing_objects": len(r.missing), "download_ms": (time.perf_counter() - t) * 1000}
    except RecoveryError as e:
        return {"outcome": "detected_unrecoverable", "detail": str(e),
                "download_ms": (time.perf_counter() - t) * 1000}


def one(run, cl, size, rep):
    d1, d2 = run.payload(size), run.payload(size)
    v1, v2 = P.encode(d1, version=1), P.encode(d2, version=2)
    rows = []
    for name, fn in SCENARIOS.items():
        for c in range(P.NUM_CSP):
            fid = run.fid(size, rep, name, c)
            cl.upload(fid, v1); cl.upload(fid, v2)
            fn(cl, fid, c, v1)
            res = attempt(cl, fid, v2, expected_version=None)
            res_data_current = res["outcome"] == "current"
            identified = None
            if name == "corrupt_shards":
                identified = sorted(res.get("bad_shards", [])) == P.shards_of(c)
            elif name == "corrupt_share":
                identified = res_data_current and c not in res["share_pair"]
            rows.append({"size_mb": size, "rep": rep, "scenario": name, "provider": c, **res,
                         "returned_current": res_data_current, "identified": identified,
                         "integrity_ok": res_data_current})
            cl.delete(fid)
    fid = run.fid(size, rep, "rollback_two")
    cl.upload(fid, v1); cl.upload(fid, v2)
    write(cl, fid, v1, [0, 1])
    without = attempt(cl, fid, v2, expected_version=None)
    with_idx = attempt(cl, fid, v2, expected_version=2)
    rows.append({"size_mb": size, "rep": rep, "scenario": "rollback_two", "provider": "0+1",
                 "without_index": without, "with_index": with_idx,
                 "detected_without_index": without["outcome"] != "stale",
                 "detected_with_index": with_idx["outcome"] == "detected_unrecoverable",
                 "download_ms": with_idx["download_ms"]})
    cl.delete(fid)
    return rows


if __name__ == "__main__":
    run = Run(__file__)
    cl = run.client()
    for size in run.sizes:
        for rep in run.reps:
            try:
                rows = one(run, cl, size, rep)
                for r in rows:
                    run.trial(r)
                single = [r for r in rows if r["scenario"] != "rollback_two"]
                print(f"  {size} MB rep {rep}: current file returned {sum(r['returned_current'] for r in single)}/{len(single)}")
            except Exception as e:  # noqa: BLE001
                run.error(e, size_mb=size, rep=rep)
    ok = [t for t in run.trials if "error" not in t]
    single = [t for t in ok if t["scenario"] != "rollback_two"]
    ident = [t for t in single if t["identified"] is not None]
    rb2 = [t for t in ok if t["scenario"] == "rollback_two"]
    summary = {"single": len(single), "single_ok": sum(t["returned_current"] for t in single),
               "identify_cases": len(ident), "identified": sum(bool(t["identified"]) for t in ident),
               "rb2": len(rb2), "rb2_detected_with_index": sum(t["detected_with_index"] for t in rb2),
               "rb2_detected_without_index": sum(t["detected_without_index"] for t in rb2)}
    checks = {"single_provider_current_file_100pct": bool(single) and summary["single_ok"] == len(single),
              "misbehaving_provider_identified_100pct": bool(ident) and summary["identified"] == len(ident),
              "two_provider_rollback_detected_with_index": bool(rb2) and summary["rb2_detected_with_index"] == len(rb2)}
    run.exit(run.finish(checks, summary, expected_trials=len(run.sizes) * run.n_reps * 13))
