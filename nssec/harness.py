"""
Test harness shared by T01-T16. It enforces PROTOCOL.md:

  * reads the test's spec.yaml and config/testbed.yaml
  * refuses to start on a host that is not the approved testbed (criterion 1)
  * refuses to start from a dirty git tree unless --allow-dirty (criterion 2)
  * records the environment: CPU, RAM, kernel, library versions, TCP settings,
    tc rules, backend, transport (criterion 3)
  * streams every raw trial to disk as it happens (criterion 4)
  * gives every run a unique id and never overwrites a result (criterion 5)
  * checks the acceptance criteria and writes PASS / FAIL into the result

Usage inside a test:

    run = Run(__file__)
    for size in run.sizes:
        for rep in run.reps:
            run.trial({...})
    run.finish(checks={"placement_rule_holds": ...}, summary={...})

Command line (same for every test):
    python tests/T01_key_placement/run.py              # real run on the testbed
    python tests/T01_key_placement/run.py --dry-run    # any machine, 1 MB, 2 reps, in-memory storage

Author: Noah Kimaru | Kyoto Institute of Technology | 2026
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import secrets
import socket
import subprocess
import sys
import time
import traceback
from datetime import datetime, timezone
from importlib import metadata
from pathlib import Path
from typing import Any, Callable, Optional

import yaml

from nssec import config as C
from nssec import network, stats
from nssec.storage import MemoryStore, NSSClient, make_stores

REQUIRED_SPEC_FIELDS = ["id", "title", "property", "rq", "hypothesis", "kind", "sizes", "reps", "pass_criteria"]
PACKAGES = ["zfec", "cryptography", "boto3", "botocore", "aioquic", "numpy", "psutil", "PyYAML"]


class HarnessError(RuntimeError):
    pass


# ---------------------------------------------------------------------------
# Environment capture
# ---------------------------------------------------------------------------
def _cmd(*args: str) -> str:
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=10, cwd=C.ROOT).stdout.strip()
    except Exception as e:  # noqa: BLE001
        return f"unavailable: {e}"


def _read(path: str) -> Optional[str]:
    try:
        return Path(path).read_text().strip()
    except Exception:
        return None


def git_state() -> dict:
    commit = _cmd("git", "rev-parse", "HEAD")
    dirty = _cmd("git", "status", "--porcelain", "--untracked-files=no")
    return {"commit": commit, "branch": _cmd("git", "rev-parse", "--abbrev-ref", "HEAD"),
            "dirty": bool(dirty), "dirty_files": dirty.splitlines()[:50]}


def cpu_info() -> dict:
    info = {"model": platform.processor() or None, "logical_cores": os.cpu_count(), "aes_ni": None}
    txt = _read("/proc/cpuinfo")
    if txt:
        for line in txt.splitlines():
            if line.startswith("model name") and not info.get("model_name"):
                info["model_name"] = line.split(":", 1)[1].strip()
            if line.startswith("flags") and info["aes_ni"] is None:
                info["aes_ni"] = " aes " in f" {line} "
    return info


def environment(cfg: dict) -> dict:
    try:
        import psutil
        ram_gb = round(psutil.virtual_memory().total / 2**30, 2)
    except Exception:
        ram_gb = None
    pkgs = {}
    for p in PACKAGES:
        try:
            pkgs[p] = metadata.version(p)
        except metadata.PackageNotFoundError:
            pkgs[p] = None
    tcp = {k: _read(f"/proc/sys/net/{k.replace('.', '/')}") for k in (
        "ipv4.tcp_congestion_control", "ipv4.tcp_rmem", "ipv4.tcp_wmem",
        "core.rmem_max", "core.wmem_max", "ipv4.tcp_slow_start_after_idle")}
    lib_hash = hashlib.sha256()
    for f in sorted((C.ROOT / "nssec").rglob("*.py")):
        lib_hash.update(f.read_bytes())
    return {
        "hostname": socket.gethostname(),
        "platform": platform.platform(),
        "kernel": platform.release(),
        "python": platform.python_version(),
        "cpu": cpu_info(),
        "ram_gb": ram_gb,
        "packages": pkgs,
        "tcp_sysctl": tcp,
        "tc": network.snapshot(cfg["testbed"]["nic"]),
        "is_root": os.geteuid() == 0,
        "nssec_library_sha256": lib_hash.hexdigest(),
    }


# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------
class Run:
    def __init__(self, test_file: str, argv: Optional[list[str]] = None):
        ap = argparse.ArgumentParser(description="NSS-EC test (see spec.yaml)")
        ap.add_argument("--dry-run", action="store_true",
                        help="1 MB, 2 reps, in-memory storage; any machine; never valid for the thesis")
        ap.add_argument("--allow-dirty", action="store_true",
                        help="run from a dirty git tree (the run is marked FAIL)")
        ap.add_argument("--note", default="", help="free-text note saved with the run")
        self.args = ap.parse_args(argv)
        self.dry = self.args.dry_run

        self.dir = Path(test_file).resolve().parent
        self.spec = yaml.safe_load((self.dir / "spec.yaml").read_text())
        missing = [f for f in REQUIRED_SPEC_FIELDS if f not in self.spec]
        if missing:
            raise HarnessError(f"spec.yaml is missing {missing}")
        self.test_id = self.spec["id"]
        self.cfg = C.load()
        std = self.cfg["standard"]

        # Parameters: named standard values, or explicit lists with a reason in the spec.
        sizes = self.spec["sizes"]
        reps = self.spec["reps"]
        self.sizes: list[int] = std["sizes_mb"][sizes] if isinstance(sizes, str) else list(sizes)
        self.n_reps: int = std["reps"][reps] if isinstance(reps, str) else int(reps)
        self.warmup_runs: int = self.spec.get("warmup_runs", std["warmup_runs"]
                                              if self.spec["kind"] == "performance" else 0)
        self.transport = self.spec.get("transport", self.cfg.get("transport", "s3"))
        if self.dry:
            d = std["dry_run"]
            self.sizes = d["sizes_mb"]
            self.n_reps = d["reps"]
            self.warmup_runs = d["warmup_runs"]
            self.transport = "memory"
        self.reps = range(1, self.n_reps + 1)

        # Pre-run checks (criteria 1 and 2): fail fast, before hours of work.
        self.host = socket.gethostname()
        self.git = git_state()
        if not self.dry:
            allowed = self.cfg["testbed"]["allowed_hosts"]
            if self.host not in allowed:
                raise HarnessError(f"host {self.host!r} is not an approved testbed {allowed}. "
                                   f"Use --dry-run to check the code on this machine.")
            if self.git["dirty"] and not self.args.allow_dirty:
                raise HarnessError("git tree has uncommitted changes; commit first "
                                   "(or --allow-dirty, which marks the run FAIL)")

        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        self.run_id = f"{stamp}_{self.host}_{secrets.token_hex(2)}"
        self.out_dir = self.dir / "results" / ("_dryrun" if self.dry else "")
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.path = self.out_dir / f"run_{self.run_id}.json"
        if self.path.exists():
            raise HarnessError(f"{self.path} exists; refusing to overwrite")
        self.stream_path = self.path.with_suffix(".trials.jsonl")
        self._stream = open(self.stream_path, "a")

        self.started = datetime.now(timezone.utc)
        self.t0 = time.perf_counter()
        self.env = environment(self.cfg)
        self.trials: list[dict] = []
        self.errors: list[dict] = []
        self.network_shaped = False
        self.network_profiles: Any = None
        self._clients: list[NSSClient] = []

        print(f"{self.test_id} {self.spec['title']}")
        print(f"  run {self.run_id} | {'DRY RUN' if self.dry else 'testbed run'} | "
              f"sizes {self.sizes} MB | reps {self.n_reps} | transport {self.transport}")

    # -- helpers for tests ----------------------------------------------------
    def client(self, transport: Optional[str] = None, section: str = "csps") -> NSSClient:
        t = "memory" if self.dry else (transport or self.transport)
        stores = make_stores(self.cfg, "s3" if t == "s3-chunked" else t, section,
                             memory_prefix=f"{self.run_id}/")
        cl = NSSClient(stores, chunk_size_mb=self.cfg.get("chunk_size_mb", 4))
        cl.ensure()
        self._clients.append(cl)
        return cl

    def extra_store(self, bucket: str, like_csp: int):
        """Another bucket on the endpoint of provider like_csp (e.g. a replacement provider)."""
        from nssec.storage import S3Store
        if self.dry:
            return MemoryStore(f"{self.run_id}/{bucket}")
        c = self.cfg["csps"][like_csp]
        cr = C.credentials(self.cfg, "csps", c["name"])
        st = S3Store(f"{c['name']}-{bucket}", c["s3_url"], bucket, cr["access_key"], cr["secret_key"])
        st.ensure()
        return st

    def fid(self, *parts: Any) -> str:
        """Unique object prefix for one trial: <test>/<run>/<parts>."""
        return "/".join([self.test_id, self.run_id] + [str(p) for p in parts])

    @staticmethod
    def payload(size_mb: float, kind: str = "random") -> bytes:
        n = int(size_mb * 1024 * 1024)
        if kind == "random":
            return secrets.token_bytes(n)
        if kind == "zeros":
            return bytes(n)
        if kind == "text":
            block = (b"NSS-EC sovereign multi-cloud storage test record 0000000000\n"
                     b"name,country,provider,amount\nalice,JP,aws,1200\nbob,KE,gcp,450\n")
            return (block * (n // len(block) + 1))[:n]
        raise ValueError(kind)

    def shape_network(self, profiles: Optional[list[dict]] = None) -> bool:
        """Apply per-CSP netem profiles (standard profile by default)."""
        self.network_profiles = profiles or [c["network"] for c in self.cfg["csps"]]
        self.network_shaped = False if self.dry else network.apply(self.cfg, profiles)
        if not self.network_shaped and not self.dry:
            print("  WARNING: network NOT shaped (needs root and tc); performance results will FAIL acceptance")
        return self.network_shaped

    def clear_network(self) -> None:
        if not self.dry:
            network.clear(self.cfg["testbed"]["nic"])

    def warmup(self, fn: Callable[[], Any]) -> None:
        for _ in range(self.warmup_runs):
            fn()

    def trial(self, record: dict) -> dict:
        record = {"trial": len(self.trials) + 1,
                  "ts_utc": datetime.now(timezone.utc).isoformat(), **record}
        self.trials.append(record)
        self._stream.write(json.dumps(record, default=_json_default) + "\n")
        self._stream.flush()
        return record

    def error(self, exc: BaseException, **context) -> dict:
        """Record an exception raised outside safe() as an error trial."""
        err = {**context, "error": f"{type(exc).__name__}: {exc}",
               "traceback": "".join(traceback.format_exception(exc, limit=5))}
        self.errors.append(err)
        print(f"  ERROR {context}: {err['error']}")
        return self.trial(err)

    def safe(self, fn: Callable[[], dict], **context) -> Optional[dict]:
        """Run one trial; an exception is recorded as an error trial, never hidden."""
        try:
            return self.trial({**context, **fn()})
        except Exception as e:  # noqa: BLE001
            return self.error(e, **context)

    # -- finish -----------------------------------------------------------------
    def finish(self, checks: dict[str, bool], summary: Optional[dict] = None,
               expected_trials: Optional[int] = None) -> Path:
        self._stream.close()
        summary = dict(summary or {})
        group_by = self.spec.get("report", {}).get("group_by")
        fields = self.spec.get("report", {}).get("fields")
        if group_by and fields:
            summary.setdefault("grouped", stats.group(
                [t for t in self.trials if "error" not in t], group_by, fields))

        prefix = f"{self.test_id}/{self.run_id}/"
        leftovers = 0
        for cl in self._clients:
            for st in cl.stores:
                try:
                    leftovers += len(st.list_sizes(prefix))
                except Exception:  # noqa: BLE001
                    pass
        summary.setdefault("leftover_objects", leftovers)
        integrity = [t["integrity_ok"] for t in self.trials if "integrity_ok" in t]
        needs_net = self.spec.get("network") == "required"
        auto = {
            "c1_approved_host": self.dry or self.host in self.cfg["testbed"]["allowed_hosts"],
            "c2_clean_git_commit": (not self.git["dirty"]) and len(self.git["commit"]) == 40,
            "c3_environment_recorded": bool(self.env.get("packages")),
            "c4_raw_trials_saved": len(self.trials) > 0,
            "c5_unique_run_id": True,
            "c6_round_trip_integrity": all(integrity) if integrity else True,
            "c7_test_checks_pass": all(checks.values()) if checks else False,
            "c8_all_trials_completed": (not self.errors) and
                (expected_trials is None or len(self.trials) == expected_trials),
            "c9_spec_complete": all(f in self.spec for f in REQUIRED_SPEC_FIELDS),
            "storage_cleaned_up": leftovers == 0,
        }
        if needs_net:
            auto["network_shaped"] = self.dry or self.network_shaped
        if self.transport == "quic" and not self.dry and needs_net:
            auto["quic_proxy_on_storage_host"] = self.cfg.get("quic_host") not in ("127.0.0.1", "localhost")
        status = "DRY-RUN" if self.dry else ("PASS" if all(auto.values()) else "FAIL")

        record = {
            "test_id": self.test_id,
            "title": self.spec["title"],
            "run_id": self.run_id,
            "status": status,
            "dry_run": self.dry,
            "note": self.args.note,
            "started_utc": self.started.isoformat(),
            "finished_utc": datetime.now(timezone.utc).isoformat(),
            "duration_s": round(time.perf_counter() - self.t0, 2),
            "spec": self.spec,
            "parameters": {"sizes_mb": self.sizes, "reps": self.n_reps,
                           "warmup_runs": self.warmup_runs, "transport": self.transport,
                           "backend": "memory" if self.dry else self.cfg.get("backend"),
                           "network_profiles": self.network_profiles,
                           "network_shaped": self.network_shaped},
            "git": self.git,
            "environment": self.env,
            "config": C.public(self.cfg),
            "acceptance": {"automatic": auto,
                           "manual": {"c10_changelog_entry_for_changes": "check CHANGELOG.md",
                                      "c11_numbers_from_result_file": "by construction (nssec/report.py)",
                                      "c12_same_hardware_comparisons": "backend, transport and tc recorded above"}},
            "checks": checks,
            "summary": summary,
            "errors": self.errors,
            "trials": self.trials,
        }
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(record, indent=1, default=_json_default))
        tmp.rename(self.path)
        self.stream_path.unlink(missing_ok=True)
        if self.dry:
            for cl in self._clients:
                for s in cl.stores:
                    if isinstance(s, MemoryStore):
                        s.objects.clear()

        print(f"\n{self.test_id} {status}  ({len(self.trials)} trials, {len(self.errors)} errors)")
        for k, v in {**auto, **checks}.items():
            print(f"  {'ok ' if v else 'NO '} {k}")
        print(f"  saved {self.path.relative_to(C.ROOT)}")
        return self.path

    def exit(self, path: Path) -> None:
        status = json.loads(path.read_text())["status"]
        sys.exit(0 if status in ("PASS", "DRY-RUN") else 1)


def _json_default(o):
    if isinstance(o, bytes):
        return o.hex()
    if isinstance(o, (set, tuple)):
        return list(o)
    if isinstance(o, Path):
        return str(o)
    return str(o)
