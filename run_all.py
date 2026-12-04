"""
NSS-EC master runner for T01-T16.

  python run_all.py --list                 # test index
  python run_all.py --dry-run              # every test, 1 MB, in-memory storage, any machine
  python run_all.py --only T01,T02         # selected tests on the testbed
  python run_all.py --skip T15
  python run_all.py --with-real-cloud      # also T16 (optional real providers)

T16 (real cloud) is optional and is skipped unless --with-real-cloud or --only T16.
  python run_all.py --report               # also build each test's Word report from its newest result

Each test writes tests/<T..>/results/run_<run-id>.json and exits non-zero on FAIL.
See PROTOCOL.md for what PASS means.

Author: Noah Kimaru | Kyoto Institute of Technology | 2026
"""
import argparse
import subprocess
import sys
import time
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent


def tests() -> list[tuple[str, Path, dict]]:
    out = []
    for d in sorted((ROOT / "tests").glob("T[0-9][0-9]_*")):
        spec = yaml.safe_load((d / "spec.yaml").read_text())
        out.append((spec["id"], d, spec))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--only"); ap.add_argument("--skip")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--with-real-cloud", action="store_true", help="also run optional T16")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--report", action="store_true")
    a = ap.parse_args()

    all_tests = tests()
    if a.list:
        for tid, d, spec in all_tests:
            print(f"  {tid}  {spec['title']:<55} {spec['property']}  [{spec['rq']}]")
        return
    run = all_tests
    if a.only:
        want = {x.strip() for x in a.only.split(",")}
        unknown = want - {t[0] for t in all_tests}
        if unknown:
            sys.exit(f"unknown test ids: {sorted(unknown)}")
        run = [t for t in run if t[0] in want]
    elif not a.with_real_cloud:
        run = [t for t in run if not t[2].get("optional")]
    if a.skip:
        skip = {x.strip() for x in a.skip.split(",")}
        run = [t for t in run if t[0] not in skip]

    passed, failed = [], []
    for tid, d, spec in run:
        print(f"\n{'=' * 72}\n{tid}  {spec['title']}\n{'=' * 72}")
        t0 = time.time()
        cmd = [sys.executable, str(d / "run.py")] + (["--dry-run"] if a.dry_run else [])
        rc = subprocess.run(cmd, cwd=ROOT).returncode
        (passed if rc == 0 else failed).append(tid)
        print(f"[{'ok' if rc == 0 else 'FAIL'}] {tid} in {time.time() - t0:.1f}s")
        if a.report:
            subprocess.run([sys.executable, "-m", "nssec.report", tid] + (["--dry-run"] if a.dry_run else []), cwd=ROOT)
    print(f"\n{len(passed)} passed, {len(failed)} failed" + (f": {', '.join(failed)}" if failed else ""))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
