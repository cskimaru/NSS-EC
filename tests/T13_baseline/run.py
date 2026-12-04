"""T13 - Same-hardware baseline: plain, AES-only, RS-only, NSS-EC. See spec.yaml."""
import hashlib, os, sys, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from nssec import pipeline as P
from nssec.harness import Run


def timed(fn):
    t = time.perf_counter(); out = fn(); return out, time.perf_counter() - t


def plain(cl, fid, data, c):
    _, up = timed(lambda: cl.stores[c].put(f"{fid}/data", data))
    got, down = timed(lambda: cl.stores[c].get(f"{fid}/data"))
    return 0.0, up, down, got == data


def aes_only(cl, fid, data, c):
    key = os.urandom(32)
    blob, enc = timed(lambda: (lambda n: n + AESGCM(key).encrypt(n, data, None))(os.urandom(12)))
    _, up = timed(lambda: cl.stores[c].put(f"{fid}/data", blob))
    t = time.perf_counter(); b = cl.stores[c].get(f"{fid}/data")
    got = AESGCM(key).decrypt(b[:12], b[12:], None); down = time.perf_counter() - t
    return enc, up, down, got == data


def rs_only(cl, fid, data, _):
    (shards, pad), enc = timed(lambda: P.rs_encode(data))
    def put_csp(c):
        for j in P.shards_of(c):
            cl.stores[c].put(f"{fid}/shard_{j}", shards[j])
    _, up = timed(lambda: list(ThreadPoolExecutor(3).map(put_csp, range(P.NUM_CSP))))
    t = time.perf_counter()
    idx = list(range(P.RS_K))
    got = P.rs_decode([cl.stores[P.csp_of_shard(j)].get(f"{fid}/shard_{j}") for j in idx], idx, pad)
    return enc, up, time.perf_counter() - t, got == data


def nss_ec(cl, fid, data, _):
    e, enc = timed(lambda: P.encode(data))
    _, up = timed(lambda: cl.upload(fid, e))
    r, down = timed(lambda: cl.download(fid))
    return enc, up, down, hashlib.sha256(r.data).hexdigest() == e.file_sha256


ARCHS = [(f"plain_csp{c}", plain, c) for c in range(3)] + [(f"aes_only_csp{c}", aes_only, c) for c in range(3)] \
        + [("rs_only", rs_only, None), ("nss_ec", nss_ec, None)]


if __name__ == "__main__":
    run = Run(__file__)
    run.shape_network()
    cl = run.client()
    for size in run.sizes:
        def warm():
            for name, fn, c in ARCHS:
                fn(cl, run.fid("warmup", size, name), run.payload(size), c)
            cl.delete(run.fid("warmup", size))
        run.warmup(warm)
        for rep in run.reps:
            data = run.payload(size)
            for name, fn, c in ARCHS:
                fid = run.fid(size, rep, name)
                def go():
                    enc, up, down, ok = fn(cl, fid, data, c)
                    return {"encode_s": enc, "upload_s": up, "download_s": down,
                            "upload_throughput_mb_s": size / (enc + up), "integrity_ok": ok}
                r = run.safe(go, arch=name, size_mb=size, rep=rep)
                cl.delete(fid)
            print(f"  {size} MB rep {rep}: " + "  ".join(
                f"{t['arch']} {t.get('upload_throughput_mb_s', 0):.1f}" for t in run.trials[-len(ARCHS):]))
    run.clear_network()
    ok = [t for t in run.trials if "error" not in t]
    mean = lambda a, f: sum(t[f] for t in ok if t["arch"] == a) / max(1, sum(t["arch"] == a for t in ok))
    tp = {a: round(mean(a, "upload_throughput_mb_s"), 2) for a, _, _ in ARCHS}
    up_rs, up_ns = mean("rs_only", "upload_s"), mean("nss_ec", "upload_s")
    summary = {"throughput_by_arch": tp, "nssec_vs_rs_pct": 100.0 * (up_ns - up_rs) / up_rs if up_rs else 0.0}
    checks = {"all_round_trips_verified": bool(ok) and all(t["integrity_ok"] for t in ok)}
    run.exit(run.finish(checks, summary, expected_trials=len(run.sizes) * run.n_reps * len(ARCHS)))
