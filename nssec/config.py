"""Load config/testbed.yaml and the git-ignored config/secrets.yaml."""

from __future__ import annotations

import copy
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = ROOT / "config"


def load(path: Path | None = None) -> dict:
    cfg = yaml.safe_load((path or CONFIG_DIR / "testbed.yaml").read_text())
    secrets_path = CONFIG_DIR / "secrets.yaml"
    secrets = yaml.safe_load(secrets_path.read_text()) if secrets_path.exists() else {}
    cfg["_secrets"] = secrets or {}
    return cfg


def public(cfg: dict) -> dict:
    """The config as stored in result files: everything except credentials."""
    out = copy.deepcopy(cfg)
    out.pop("_secrets", None)
    return out


def credentials(cfg: dict, section: str, name: str) -> dict:
    creds = cfg.get("_secrets", {}).get(section, {}).get(name)
    if not creds or "CHANGE_ME" in str(creds):
        raise RuntimeError(
            f"No credentials for {section}/{name}. Copy config/secrets.example.yaml "
            f"to config/secrets.yaml and fill it in.")
    return creds
