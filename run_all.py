"""
NSS-EC — Master Test Runner
Cryptographically Sovereign Multi-Cloud Storage:
A Nested Secret Sharing and Erasure-Coded Architecture for Data Sovereignty
Without Sovereign Infrastructure

Tests are grouped by research chapter. Run all or selectively by chapter/test ID.

Usage:
  python run_all.py                        # run everything in order
  python run_all.py --chapter 4            # security proofs only
  python run_all.py --only T08,T_ADVERSARY # specific tests
  python run_all.py --skip T16B2,T16B3     # skip appendix detail tests

Test suite overview by research chapter:

  CHAPTER 4 — Cryptographic Correctness (Core Security Proofs)
    T05  Confidentiality: Shannon entropy + single-provider breach attempt
    T06  Integrity: AES-256-GCM tamper detection
    T07  Shamir threshold: k=2 passes, k=1 fails
    T08  Full-rotation placement rule (THE novel contribution)
    T10  Reed-Solomon RS(9,6) exhaustive threshold proof
    T_ADVERSARY  Adversarial model: legal subpoena / full CSP cooperation

  CHAPTER 5 — Resilience and Operational Security
    T04  1-CSP failure: recovery from any single provider loss
    T11  Proactive rekeying: defeat slow-compromise attacker
    T13  Cascading failure: 3 sequential CSP failures, all recovered
    T09  Provider replacement: migration without plaintext exposure

  CHAPTER 6 — Storage Efficiency and Overhead
    T12  Storage overhead: NSS (1×/1.5×) vs raw SSS (3×) vs RS-only
    T_COMPARE  Comparative baseline: NSS-EC vs Plain S3 vs AES-only vs RS-only

  CHAPTER 7 — Performance Characterisation
    T14  Full throughput profile (upload + download, all 3 CSPs, 4 stages)
    T15  Memory and time per pipeline stage (tracemalloc + psutil)
    T03  Pipeline overhead: RS encode dominates stall

  CHAPTER 8 — TCP RTO Cliff and Solution
    T16A Unencrypted ceiling baseline
    T16B RTT sweep (2–250ms): cliff discovered at ~50ms
    T16D Kernel RTO tuning attempt (negative result — proves stall > RTO)
    T16E Chunked upload: cliff eliminated (THE engineering contribution)

  APPENDIX A — Cliff Characterisation Detail
    T16B2  Dense RTT sweep 40–60ms
    T16B3  Straddle zone 49.0–51.0ms (bimodal σ=4.3%)

  APPENDIX B — Negative Results and Supporting Evidence
    T16C  Batch vs stream pipeline (streaming is not faster)
    T01   Parallel vs sequential transfer
    T02   Network conditions sweep

Author: Noah Kimaru | Kyoto Institute of Technology | 2026
"""

import sys
import subprocess
import time
import argparse

# Ordered test registry — chapter structure determines run order
CHAPTER_4_SECURITY = [
    ("T05",         "tests/T05_entropy/run.py",             "Confidentiality: entropy + single-provider breach"),
    ("T06",         "tests/T06_tamper/run.py",              "Integrity: AES-256-GCM tamper detection"),
    ("T07",         "tests/T07_threshold/run.py",           "Shamir threshold (k=2 passes, k=1 fails)"),
    ("T08",         "tests/T08_key_mismatch/run.py",        "Full-rotation key placement rule [NOVEL CONTRIBUTION]"),
    ("T10",         "tests/T10_erasure_coding/run.py",      "RS(9,6) exhaustive threshold: all 84 combos"),
    ("T_ADVERSARY", "tests/T_ADVERSARY/run.py",             "Adversarial model: legal subpoena / CSP cooperation"),
]

CHAPTER_5_RESILIENCE = [
    ("T04", "tests/T04_recovery/run.py",            "1-CSP failure recovery"),
    ("T11", "tests/T11_rekeying/run.py",             "Proactive rekeying: slow-compromise defence"),
    ("T13", "tests/T13_cascading_failure/run.py",   "Cascading failure: 3 sequential CSP failures"),
    ("T09", "tests/T09_provider_replacement/run.py","Provider replacement without plaintext exposure"),
]

CHAPTER_6_EFFICIENCY = [
    ("T12",       "tests/T12_storage_efficiency/run.py", "Storage overhead: NSS vs SSS-on-data vs RS-only"),
    ("T_COMPARE", "tests/T_COMPARE/run.py",              "Comparative baseline: NSS-EC vs alternatives"),
]

CHAPTER_7_PERFORMANCE = [
    ("T14", "tests/T14_throughput_diagnostic/run.py", "Full throughput profile (4 stages)"),
    ("T15", "tests/T15_memory/run.py",                "Memory + time per pipeline stage"),
    ("T03", "tests/T03_pipeline_overhead/run.py",     "Pipeline overhead: RS encode stall"),
]

CHAPTER_8_TCP = [
    ("T16A", "tests/T16A_baseline/run.py",   "Unencrypted ceiling baseline"),
    ("T16B", "tests/T16B_rtt_sweep/run.py",  "RTT sweep 2–250ms: cliff at ~50ms"),
    ("T16D", "tests/T16D_rto_fix/run.py",    "Kernel RTO tuning failure (negative result)"),
    ("T16E", "tests/T16E_chunked/run.py",    "Chunked upload: cliff eliminated [ENGINEERING CONTRIBUTION]"),
]

APPENDIX_A = [
    ("T16B2", "tests/T16B2_dense_rtt/run.py",  "Dense RTT 40–60ms"),
    ("T16B3", "tests/T16B3_straddle/run.py",   "Straddle zone 49–51ms (bimodal proof)"),
]

APPENDIX_B = [
    ("T16C", "tests/T16C_batch_vs_stream/run.py", "Batch vs stream (negative result)"),
    ("T01",  "tests/T01_parallel/run.py",         "Parallel vs sequential"),
    ("T02",  "tests/T02_network/run.py",           "Network conditions sweep"),
]

CHAPTER_MAP = {
    "4": ("Chapter 4 — Security Proofs",         CHAPTER_4_SECURITY),
    "5": ("Chapter 5 — Resilience",              CHAPTER_5_RESILIENCE),
    "6": ("Chapter 6 — Storage Efficiency",      CHAPTER_6_EFFICIENCY),
    "7": ("Chapter 7 — Performance",             CHAPTER_7_PERFORMANCE),
    "8": ("Chapter 8 — TCP RTO Cliff",           CHAPTER_8_TCP),
    "A": ("Appendix A — Cliff Detail",           APPENDIX_A),
    "B": ("Appendix B — Supporting Evidence",    APPENDIX_B),
}

ALL_TESTS = (
    CHAPTER_4_SECURITY +
    CHAPTER_5_RESILIENCE +
    CHAPTER_6_EFFICIENCY +
    CHAPTER_7_PERFORMANCE +
    CHAPTER_8_TCP +
    APPENDIX_A +
    APPENDIX_B
)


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
    parser.add_argument("--only",    help="Comma-separated test IDs to run (e.g. T08,T_ADVERSARY)")
    parser.add_argument("--skip",    help="Comma-separated test IDs to skip")
    parser.add_argument("--chapter", help="Run only this chapter (4,5,6,7,8,A,B)")
    parser.add_argument("--list",    action="store_true", help="List all tests and exit")
    args = parser.parse_args()

    if args.list:
        for chapter_id, (chapter_name, tests) in CHAPTER_MAP.items():
            print(f"\n{chapter_name}")
            for tid, script, desc in tests:
                print(f"  {tid:<14}  {desc}")
        return

    # Determine which tests to run
    if args.chapter:
        if args.chapter not in CHAPTER_MAP:
            print(f"Unknown chapter: {args.chapter}. Valid: {list(CHAPTER_MAP.keys())}")
            sys.exit(1)
        _, run_list = CHAPTER_MAP[args.chapter]
    elif args.only:
        only_set = set(x.strip() for x in args.only.split(","))
        run_list = [(tid, s, d) for tid, s, d in ALL_TESTS if tid in only_set]
        missing = only_set - {tid for tid, _, _ in run_list}
        if missing:
            print(f"Unknown test IDs: {missing}")
    else:
        run_list = ALL_TESTS

    if args.skip:
        skip_set = set(x.strip() for x in args.skip.split(","))
        run_list = [(tid, s, d) for tid, s, d in run_list if tid not in skip_set]

    print(f"\nNSS-EC Test Suite")
    print(f"Cryptographically Sovereign Multi-Cloud Storage")
    print(f"Running {len(run_list)} tests\n")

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
