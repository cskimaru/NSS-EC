"""
T01-P — Parallel Encode Throughput (companion to T01 Key Placement)
Dimension: Performance (client-side encode)

TARGET
======
T01 reports encode throughput of ~170-190 MB/s. That number is CLIENT CPU speed
of the RS(9,6) + AES-256-GCM pipeline on data already in RAM. It is NOT network
throughput: no storage I/O happens in this test, so the Silo S3 cluster
(3 x MinIO on TrueNAS) is not exercised and the 1 Gbps line rate is irrelevant.
This test measures how much faster the same pipeline runs when SHA-256,
Reed-Solomon and AES-GCM are parallelised (core/nss_ec_parallel.py).

VARIANTS (same random input, same machine, order rotated each rep)
  sequential   hash -> RS -> AES shard 0..8, one thread       (original design)
  threaded_aes core.nss_ec.encode(): RS single-thread, AES in a thread pool
  parallel     core.nss_ec_parallel.encode_parallel(): hash + RS sub-ranges + AES
               overlapped in one thread pool

PHASES
  0. Correctness gate: parallel output must decrypt to byte-identical shards
     produced by the original rs_encode() and round-trip through decode().
     The run aborts if this fails.
  1. Main matrix: sizes x reps x 3 variants (parallel uses all logical CPUs).
  2. Worker scaling: parallel variant at --scaling-size MB with 1, 2, 4, ... CPUs.

Timer wraps only the encode call. Random data generation is outside it.
Throughput = size_mb / encode_time_s (same definition as T01).

Usage:   python3 tests/T01_parallel_encode/run.py [--reps 10] [--sizes 100,500,1000]
Author: Noah Kimaru | Kyoto Institute of Technology | 2026
"""
import argparse, gc, hashlib, math, multiprocessing, os, platform, secrets, statistics, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../.."))

from core.nss_ec import encode as encode_threaded_aes
from core.nss_ec_parallel import encode_sequential, encode_parallel, verify_equivalence
from core.results import save

RUN_NUMBER = 1
CPUS = multiprocessing.cpu_count()
VARIANTS = ["sequential", "threaded_aes", "parallel"]


def run_variant(name, data):
    t = time.perf_counter()
    if name == "sequential":
        r = encode_sequential(data)
    elif name == "threaded_aes":
        r = encode_threaded_aes(data)
    else:
        r = encode_parallel(data, CPUS)
    dt = time.perf_counter() - t
    timings = {k: round(v, 2) for k, v in r.timings.items() if isinstance(v, (int, float))}
    ok = len(r.shards) == 9
    del r
    return dt, timings, ok


def stats(xs):
    return {
        "n": len(xs), "mean": round(statistics.mean(xs), 2),
        "std": round(statistics.stdev(xs), 2) if len(xs) > 1 else 0.0,
        "min": round(min(xs), 2), "max": round(max(xs), 2),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=10)
    ap.add_argument("--sizes", default="100,200,300,400,500,600,700,800,900,1000")
    ap.add_argument("--scaling-size", type=int, default=500)
    ap.add_argument("--scaling-reps", type=int, default=10)
    a = ap.parse_args()
    sizes = [int(s) for s in a.sizes.split(",")]

    print("=" * 70)
    print(f"T01-P  Parallel encode | CPUs={CPUS} | sizes={sizes} MB | reps={a.reps}")
    print("=" * 70)

    # Phase 0: correctness gate
    gate_data = secrets.token_bytes(64 * 1024 * 1024 + 5)   # +5 forces padding
    gate = {}
    for w in sorted({1, 2, CPUS}):
        gate[str(w)] = verify_equivalence(gate_data, w)
        print(f"  correctness gate (workers={w}): {gate[str(w)]}")
        if not all(gate[str(w)].values()):
            print("  *** ABORT: parallel encode does not match reference ***")
            sys.exit(1)
    del gate_data

    # Phase 1: main matrix
    records = []
    total = len(sizes) * a.reps
    done = 0
    for size_mb in sizes:
        for rep in range(1, a.reps + 1):
            done += 1
            data = secrets.token_bytes(size_mb * 1024 * 1024)
            order = VARIANTS[rep % 3:] + VARIANTS[:rep % 3]
            line = []
            for v in order:
                gc.collect()
                dt, tm, ok = run_variant(v, data)
                tp = size_mb / dt
                records.append({"size_mb": size_mb, "rep": rep, "variant": v,
                                "workers": CPUS if v == "parallel" else 1 if v == "sequential" else min(9, CPUS),
                                "encode_time_s": round(dt, 4), "encode_throughput_mbps": round(tp, 2),
                                "shards_ok": ok, "timings_ms": tm})
                line.append(f"{v}={tp:.0f}")
            print(f"  [{done}/{total}] {size_mb} MB rep {rep}  " + "  ".join(line) + " MB/s")
            del data

    # Phase 2: worker scaling
    scaling = []
    ws = sorted({1, 2, 4, 8, CPUS} & set(range(1, CPUS + 1)))
    ssize = a.scaling_size
    print(f"\n  worker scaling @ {ssize} MB, workers={ws}")
    for rep in range(1, a.scaling_reps + 1):
        data = secrets.token_bytes(ssize * 1024 * 1024)
        for w in ws:
            gc.collect()
            t = time.perf_counter()
            r = encode_parallel(data, w)
            dt = time.perf_counter() - t
            del r
            scaling.append({"size_mb": ssize, "rep": rep, "workers": w,
                            "encode_time_s": round(dt, 4),
                            "encode_throughput_mbps": round(ssize / dt, 2)})
        del data
    scaling_summary = {str(w): stats([s["encode_throughput_mbps"] for s in scaling if s["workers"] == w]) for w in ws}
    for w in ws:
        print(f"    workers={w}: {scaling_summary[str(w)]['mean']} MB/s (std {scaling_summary[str(w)]['std']})")

    # Summary
    per_size = {}
    for sz in sizes:
        row = {}
        for v in VARIANTS:
            row[v] = stats([r["encode_throughput_mbps"] for r in records if r["size_mb"] == sz and r["variant"] == v])
        row["speedup_parallel_vs_sequential"] = round(row["parallel"]["mean"] / row["sequential"]["mean"], 2)
        row["speedup_parallel_vs_threaded_aes"] = round(row["parallel"]["mean"] / row["threaded_aes"]["mean"], 2)
        per_size[str(sz)] = row
    overall = {v: stats([r["encode_throughput_mbps"] for r in records if r["variant"] == v]) for v in VARIANTS}

    save("T01_parallel_encode", RUN_NUMBER, {
        "cpu_count": CPUS,
        "cpu_model": next((l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name")), "unknown"),
        "sizes_mb": sizes, "reps": a.reps,
        "correctness_gate": gate,
        "measurements": records,
        "per_size_summary": per_size,
        "overall_throughput_mbps": overall,
        "worker_scaling": {"measurements": scaling, "summary": scaling_summary, "size_mb": ssize},
        "infrastructure_note": ("Encode runs in client RAM; no storage I/O. Silo S3 "
                                "(3x MinIO on TrueNAS) is the project's storage backend but is not exercised by this test."),
    })

    print("\nOverall mean throughput (MB/s):")
    for v in VARIANTS:
        print(f"  {v:13s} {overall[v]['mean']:8.1f}  (std {overall[v]['std']})")
    print(f"  speedup parallel vs sequential   : {overall['parallel']['mean'] / overall['sequential']['mean']:.2f}x")
    print(f"  speedup parallel vs threaded_aes : {overall['parallel']['mean'] / overall['threaded_aes']['mean']:.2f}x")


if __name__ == "__main__":
    main()
