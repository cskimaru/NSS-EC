"""
tc-netem control. Shapes traffic from the client NIC to each emulated CSP,
matching on destination host and the CSP's S3 port (and QUIC port), so each
provider gets its own RTT, jitter, rate and loss (asymmetric profiles).

Replaces the old tc_netem.sh, which matched SeaweedFS ports 8333-8335 while
the data actually went to MinIO ports 9000/9010/9020, so no delay was applied.

Needs root. Without root, apply() returns False and the harness records the
run as not network-shaped (performance tests then fail acceptance).
"""

from __future__ import annotations

import os
import shutil
import subprocess


def _tc(args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["tc"] + args.split(), capture_output=True, text=True, check=check)


def can_shape() -> bool:
    return os.geteuid() == 0 and shutil.which("tc") is not None


def clear(nic: str) -> None:
    if can_shape():
        _tc(f"qdisc del dev {nic} root", check=False)


def apply(cfg: dict, profiles: list[dict] | None = None) -> bool:
    """
    Apply one netem profile per CSP. profiles defaults to cfg['csps'][i]['network'].
    Each profile: {rtt_ms, jitter_ms, rate_mbit, loss_pct}.

    Shaping is on egress only, so the whole RTT is applied as egress delay
    (the old script used RTT/2 on egress, which gave half the intended RTT).
    The rate limit therefore applies to uploads; downloads see the RTT but
    not the rate cap. Reports must state this (PROTOCOL.md, Limitations).
    """
    if not can_shape():
        return False
    nic, host = cfg["testbed"]["nic"], cfg["testbed"]["storage_host"]
    profiles = profiles or [c["network"] for c in cfg["csps"]]
    clear(nic)
    _tc(f"qdisc add dev {nic} root handle 1: htb default 99")
    _tc(f"class add dev {nic} parent 1: classid 1:99 htb rate 10gbit")
    for i, (csp, p) in enumerate(zip(cfg["csps"], profiles), start=1):
        delay = p["rtt_ms"]
        jitter = p.get("jitter_ms", 0)
        netem = f"delay {delay}ms"
        if jitter:
            netem += f" {jitter}ms distribution normal"
        if p.get("loss_pct"):
            netem += f" loss {p['loss_pct']}%"
        _tc(f"class add dev {nic} parent 1: classid 1:{i} htb rate {p['rate_mbit']}mbit")
        _tc(f"qdisc add dev {nic} parent 1:{i} handle {10 * i}: netem {netem} limit 100000")
        for port, proto in ((csp["s3_port"], "6"), (csp.get("quic_port"), "17")):
            if port:
                _tc(f"filter add dev {nic} parent 1: protocol ip prio 1 u32 "
                    f"match ip dst {host}/32 match ip protocol {proto} 0xff "
                    f"match ip dport {port} 0xffff flowid 1:{i}")
    return True


def snapshot(nic: str) -> str:
    """tc state, saved in every result file."""
    if not shutil.which("tc"):
        return "tc not available"
    out = []
    for what in ("qdisc", "class", "filter"):
        r = subprocess.run(["tc", what, "show", "dev", nic], capture_output=True, text=True)
        out.append(f"== tc {what} ==\n{r.stdout.strip() or r.stderr.strip()}")
    return "\n".join(out)


if __name__ == "__main__":
    import sys
    from nssec import config
    cfg = config.load()
    cmd = sys.argv[1] if len(sys.argv) > 1 else "status"
    if cmd == "apply":
        print("applied" if apply(cfg) else "not applied: run as root with tc installed")
    elif cmd == "clear":
        clear(cfg["testbed"]["nic"]); print("cleared")
    print(snapshot(cfg["testbed"]["nic"]))


# Enhanced TCP for a big fat pipe (supervisor's advice): BBR congestion control
# and socket buffers sized for the bandwidth-delay product (128 MB max).
ENHANCED_TCP = {
    "net.ipv4.tcp_congestion_control": "bbr",
    "net.core.rmem_max": "134217728",
    "net.core.wmem_max": "134217728",
    "net.ipv4.tcp_rmem": "4096 87380 134217728",
    "net.ipv4.tcp_wmem": "4096 65536 134217728",
}


def _sysctl_get(key: str) -> str:
    return subprocess.run(["sysctl", "-n", key], capture_output=True, text=True).stdout.strip()


def tcp_enhanced() -> dict:
    """Apply ENHANCED_TCP and return the previous values for tcp_restore()."""
    prev = {k: _sysctl_get(k) for k in ENHANCED_TCP}
    subprocess.run(["modprobe", "tcp_bbr"], capture_output=True)
    for k, v in ENHANCED_TCP.items():
        subprocess.run(["sysctl", "-w", f"{k}={v}"], capture_output=True, check=True)
    return prev


def tcp_restore(prev: dict) -> None:
    for k, v in prev.items():
        if v:
            subprocess.run(["sysctl", "-w", f"{k}={v}"], capture_output=True)
