"""Harness, specs and report: every test must run end to end in --dry-run."""
import json, subprocess, sys
from pathlib import Path

import pytest
import yaml

from nssec.harness import REQUIRED_SPEC_FIELDS, HarnessError, Run

ROOT = Path(__file__).resolve().parents[1]
TESTS = sorted((ROOT / "tests").glob("T[0-9][0-9]_*"))


def test_sixteen_tests_with_unique_ids():
    ids = [yaml.safe_load((d / "spec.yaml").read_text())["id"] for d in TESTS]
    assert ids == [f"T{i:02d}" for i in range(1, 17)]
    for d, i in zip(TESTS, ids):
        assert d.name.startswith(i + "_")


@pytest.mark.parametrize("d", TESTS, ids=[d.name for d in TESTS])
def test_spec_complete(d):
    spec = yaml.safe_load((d / "spec.yaml").read_text())
    assert not [f for f in REQUIRED_SPEC_FIELDS if f not in spec]
    assert spec["report"]["findings"] and spec["report"]["limitations"]


def test_refuses_unapproved_host():
    import socket
    from nssec import config
    if socket.gethostname() in config.load()["testbed"]["allowed_hosts"]:
        pytest.skip("running on the approved testbed")
    with pytest.raises(HarnessError, match="not an approved testbed"):
        Run(str(TESTS[0] / "run.py"), argv=[])


@pytest.mark.parametrize("d", TESTS, ids=[d.name for d in TESTS])
def test_dry_run_and_report(d):
    r = subprocess.run([sys.executable, str(d / "run.py"), "--dry-run"], cwd=ROOT,
                       capture_output=True, text=True, timeout=600)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    newest = sorted((d / "results" / "_dryrun").glob("run_*.json"))[-1]
    res = json.loads(newest.read_text())
    assert res["status"] == "DRY-RUN" and not res["errors"]
    assert all(res["checks"].values()), res["checks"]
    auto = {k: v for k, v in res["acceptance"]["automatic"].items() if k != "c2_clean_git_commit"}
    assert all(auto.values()), auto
    from nssec.report import build
    out = build(newest)
    assert out.exists() and out.stat().st_size > 5000
