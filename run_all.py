"""
NSS-EC — Master Test Runner
Cryptographically Sovereign Multi-Cloud Storage:
A Nested Secret Sharing and Erasure-Coded Architecture for Data Sovereignty
Without Sovereign Infrastructure

Usage:
  python run_all.py                    # run all 13 tests in order
  python run_all.py --only T01,T02     # specific tests by ID
  python run_all.py --skip T12,T13     # skip specific tests
  python run_all.py --list             # print test index and exit

Test index (T01–T13):

  T01   Full-rotation key placement rule [novel contribution — sovereignty proof]
  T02   Shamir threshold: k=2 passes, k=1 fails (Shamir layer independently tested)
  T03   Integrity: AES-256-GCM tamper detection (all 9 shards per trial)
  T04   Reed-Solomon RS(9,6) exhaustive threshold: all C(9,6)=84 shard combos
  T05   Adversarial model: legal subpoena / full CSP cooperation cannot recover data
  T06   Single CSP failure: recovery from any one provider going offline
  T07   Cascading failure: 3 sequential CSP failures, all data recovered
  T08   Proactive rekeying: old shares blocked, new shares reconstruct correctly
  T09   Provider replacement: migration to new bucket without plaintext exposure
  T10   Storage overhead: NSS-EC (1.5×) vs raw SSS (3×) vs RS-only
  T11   Comparative baseline: NSS-EC vs Plain S3 vs AES-only vs RS-only
  T12   Performance profiling: throughput (all stages) + memory per stage
  T13   TCP RTO cliff: discovery → kernel fix attempt (negative) → chunked solution

Author: Noah Kimaru | Kyoto Institute of Technology | 2026
"""

import sys
import subprocess
import time
import argparse

# Ordered test registry — T01 through T13
ALL_TESTS = [
    ("T01", "tests/T08_key_mismatch/run.py",
     "Full-rotation key placement rule [novel contribution]"),

    ("T02", "tests/T07_threshold/run.py",
     "Shamir threshold: k=2 passes, k=1 fails (Shamir layer isolated)"),

    ("T03", "tests/T06_tamper/run.py",
     "Integrity: AES-256-GCM tamper detection (all 9 shards per trial)"),

    ("T04", "tests/T10_erasure_coding/run.py",
     "RS(9,6) exhaustive threshold: all C(9,6)=84 shard combinations"),

    ("T05", "tests/T_ADVERSARY/run.py",
     "Adversarial model: legal subpoena + full CSP cooperation"),

    ("T06", "tests/T04_recovery/run.py",
     "Single CSP failure: recovery from any one provider going offline"),

    ("T07", "tests/T13_cascading_failure/run.py",
     "Cascading failure: 3 sequential CSP failures, all data recovered"),

    ("T08", "tests/T11_rekeying/run.py",
     "Proactive rekeying: old shares blocked, new shares reconstruct correctly"),

    ("T09", "tests/T09_provider_replacement/run.py",
     "Provider replacement: live migration without plaintext exposure"),

    ("T10", "tests/T12_storage_efficiency/run.py",
     "Storage overhead: NSS-EC vs SSS-on-data vs RS-only"),

    ("T11", "tests/T_COMPARE/run.py",
     "Comparative baseline: NSS-EC vs Plain S3 vs AES-only vs RS-only"),

    ("T12", "tests/T14_throughput_diagnostic/run.py",
     "Performance profiling: throughput (upload + download, all pipeline stages)"),

    ("T12b", "tests/T15_memory/run.py",
     "Memory profiling: tracemalloc + psutil per pipeline stage"),

    ("T13", "tests/T13_tcp_rto/run.py",
     "TCP RTO cliff: discovery → kernel fix attempt (negative) → chunked solution"),
]


def run_test(test_id: str, script: str, description: str) -> bool:
    print(f"\n{'='*70}")
    print(f"  {test_id}: {description}")
    print(f"{'='*70}")
    t0 = time.time()
    result = subprocess.run([sys.executable, script], cwd="/home/claude/nss-ec")
    elapsed = time.time() - t0
    status = "PASS" if result.returncode == 0 else "FAIL"
    print(f"\n  [{status}] {test_id} completed in {elapsed:.1f}s")
    return result.returncode == 0


def main():
    parser = argparse.ArgumentParser(description="NSS-EC Master Test Runner")
    parser.add_argument("--only", help="Comma-separated test IDs to run (e.g. T01,T03,T13)")
    parser.add_argument("--skip", help="Comma-separated test IDs to skip")
    parser.add_argument("--list", action="store_true", help="Print test index and exit")
    args = parser.parse_args()

    if args.list:
        print("\nNSS-EC Test Index")
        print(f"{'─'*70}")
        for tid, _, desc in ALL_TESTS:
            print(f"  {tid:<6}  {desc}")
        print()
        return

    run_list = ALL_TESTS

    if args.only:
        only_set = set(x.strip() for x in args.only.split(","))
        run_list = [(tid, s, d) for tid, s, d in ALL_TESTS if tid in only_set]
        missing = only_set - {tid for tid, _, _ in run_list}
        if missing:
            print(f"Unknown test IDs: {missing}")
            sys.exit(1)

    if args.skip:
        skip_set = set(x.strip() for x in args.skip.split(","))
        run_list = [(tid, s, d) for tid, s, d in run_list if tid not in skip_set]

    print(f"\nNSS-EC Test Suite — T01 through T13")
    print(f"Cryptographically Sovereign Multi-Cloud Storage")
    print(f"{'─'*70}")
    print(f"Running {len(run_list)} test(s)\n")

    passed, failed = [], []
    for tid, script, desc in run_list:
        ok = run_test(tid, script, desc)
        (passed if ok else failed).append(tid)

    print(f"\n{'='*70}")
    print(f"RESULTS: {len(passed)} passed, {len(failed)} failed")
    if passed:
        print(f"  Passed: {', '.join(passed)}")
    if failed:
        print(f"  FAILED: {', '.join(failed)}")
        sys.exit(1)


if __name__ == "__main__":
    main()
