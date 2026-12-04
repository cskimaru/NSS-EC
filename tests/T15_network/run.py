"""
T15 - Network conditions. See spec.yaml.

Phases:
  rtt_sweep   same RTT and 100 Mbit/s for all providers, RTT from 2 to 200 ms
  loss_sweep  asymmetric standard profile with 0-2 % loss on every link
  standard    asymmetric standard profile, no extra loss
Each point is measured with each transport. s3-bbr is S3 over enhanced TCP
(BBR + BDP-sized buffers, nssec.network.ENHANCED_TCP), set only for its own
trials and restored afterwards.
"""
import hashlib, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from nssec import network, pipeline as P
from nssec.harness import Run


def roundtrip(cl, fid, data, transport):
    if transport == "s3-chunked":
        t = time.perf_counter(); cl.upload_chunked(fid, data); up = time.perf_counter() - t
        t = time.perf_counter(); got = cl.download_chunked(fid); down = time.perf_counter() - t
        return up, down, got == data
    t = time.perf_counter(); enc = P.encode(data); cl.upload(fid, enc); up = time.perf_counter() - t
    t = time.perf_counter(); got = cl.download(fid).data; down = time.perf_counter() - t
    return up, down, hashlib.sha256(got).hexdigest() == enc.file_sha256


if __name__ == "__main__":
    run = Run(__file__)
    std = [dict(c["network"]) for c in run.cfg["csps"]]
    transports, skipped = [], []
    for tr in run.spec["transports"]:
        if tr == "quic" and not run.dry and run.cfg.get("quic_host") in ("127.0.0.1", "localhost"):
            skipped.append("quic (proxy on loopback would bypass the shaped link)")
            continue
        transports.append(tr)
    clients = {tr: run.client("s3" if tr == "s3-bbr" else tr) for tr in transports}

    points = [("rtt_sweep", rtt, 0.0, [{"rtt_ms": rtt, "jitter_ms": 0, "rate_mbit": run.spec["sweep_rate_mbit"],
                                        "loss_pct": 0} for _ in range(3)]) for rtt in run.spec["rtt_sweep_ms"]]
    points += [("loss_sweep", None, loss, [dict(p, loss_pct=loss) for p in std]) for loss in run.spec["loss_sweep_pct"]]
    points += [("standard", None, None, std)]

    for phase, rtt, loss, profiles in points:
        run.shape_network(profiles)
        for size in run.sizes:
            for tr in transports:
                cl = clients[tr]
                prev = network.tcp_enhanced() if tr == "s3-bbr" and not run.dry else None
                run.warmup(lambda: (roundtrip(cl, run.fid("warmup"), run.payload(size), tr), cl.delete(run.fid("warmup"))))
                for rep in run.reps:
                    fid = run.fid(phase, rtt, loss, size, tr, rep)
                    def go():
                        up, down, ok = roundtrip(cl, fid, run.payload(size), tr)
                        return {"upload_s": up, "download_s": down, "upload_mb_s": size / up, "integrity_ok": ok,
                                "profiles": profiles, "network_shaped": run.network_shaped}
                    run.safe(go, phase=phase, rtt_ms=rtt, loss_pct=loss, size_mb=size, transport=tr, rep=rep)
                    cl.delete(fid)
                if prev is not None:
                    network.tcp_restore(prev)
                last = run.trials[-run.n_reps:]
                print(f"  {phase:10} rtt={rtt} loss={loss} {size} MB {tr:10} "
                      f"{sum(t.get('upload_mb_s', 0) for t in last) / len(last):.2f} MB/s")
    run.clear_network()

    ok = [t for t in run.trials if "error" not in t]
    curve = {}
    for t in ok:
        if t["phase"] == "rtt_sweep" and t["transport"] == "s3" and t["size_mb"] == min(run.sizes):
            curve.setdefault(t["rtt_ms"], []).append(t["upload_mb_s"])
    pts = sorted((r, sum(v) / len(v)) for r, v in curve.items())
    drops = [((a[1] - b[1]) / a[1] * 100, f"{a[0]}-{b[0]}") for a, b in zip(pts, pts[1:]) if a[1] > 0]
    big = max(drops, default=(0.0, "n/a"))
    summary = {"transports_run": transports, "transports_skipped": skipped or ["none"],
               "largest_drop_pct": big[0], "largest_drop_between": big[1], "s3_rtt_curve": pts}
    checks = {"all_round_trips_verified": bool(ok) and all(t["integrity_ok"] for t in ok),
              "every_point_shaped": run.dry or all(t["network_shaped"] for t in ok)}
    n_points = len(points) * len(run.sizes) * len(transports) * run.n_reps
    run.exit(run.finish(checks, summary, expected_trials=n_points))
