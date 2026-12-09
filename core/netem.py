"""
Network emulation for the Silo S3 setup (tc netem), shared by T11 and T13.

Where the delay is applied
--------------------------
The client talks QUIC to local proxies on 127.0.0.1:14433-14435 (loopback);
each proxy opens a TCP connection to its MinIO node on the Silo S3 host
(133.16.241.50, ports 9000 / 9010 / 9020). Loopback traffic is not shaped.
The delay is therefore applied on the egress of the NIC that routes to the
Silo S3 host, matched on destination IP and destination TCP port.

netem on egress only delays packets leaving the client, so one full RTT of
added latency needs delay = rtt_ms (not rtt_ms / 2). apply() verifies the
result by timing TCP connects (SYN out is delayed, SYN-ACK back is not) and
raises if the measured value is far from the requested one. Needs root.
"""
import re, socket, statistics, subprocess, time

SERVER_IP = "133.16.241.50"
MINIO_PORTS = [9000, 9010, 9020]          # AWS-Japan, GCP-APAC, Azure-US


def _run(cmd: str, check=True) -> str:
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and p.returncode != 0:
        raise RuntimeError(f"command failed ({p.returncode}): {cmd}\n{p.stderr.strip()}")
    return p.stdout


def detect_nic() -> str:
    out = _run(f"ip -o route get {SERVER_IP}")
    m = re.search(r"\bdev\s+(\S+)", out)
    if not m:
        raise RuntimeError(f"cannot find NIC routing to {SERVER_IP}: {out!r}")
    return m.group(1)


def measure_connect_ms(port: int, n: int = 5) -> float:
    vals = []
    for _ in range(n):
        t = time.perf_counter()
        s = socket.create_connection((SERVER_IP, port), timeout=10)
        vals.append((time.perf_counter() - t) * 1000)
        s.close()
    return statistics.median(vals)


def clear(nic: str = None):
    nic = nic or detect_nic()
    _run(f"tc qdisc del dev {nic} root", check=False)


def apply(rtt_ms: float, jitter_ms: float = 0.0, nic: str = None, verify: bool = True) -> dict:
    """Add rtt_ms of latency to all three MinIO ports. Returns measured values."""
    nic = nic or detect_nic()
    clear(nic)
    _run(f"tc qdisc add dev {nic} root handle 1: prio bands 4 priomap 3 3 3 3 3 3 3 3 3 3 3 3 3 3 3 3")
    jit = f" {jitter_ms}ms" if jitter_ms else ""
    _run(f"tc qdisc add dev {nic} parent 1:1 handle 10: netem delay {rtt_ms}ms{jit}")
    for port in MINIO_PORTS:
        _run(f"tc filter add dev {nic} protocol ip parent 1: prio 1 u32 "
             f"match ip dst {SERVER_IP}/32 match ip dport {port} 0xffff flowid 1:1")
    res = {"nic": nic, "requested_rtt_ms": rtt_ms}
    if verify:
        base_ms = None
        meas = {p: measure_connect_ms(p) for p in MINIO_PORTS}
        res["measured_connect_ms"] = meas
        worst = min(meas.values())
        if worst < 0.7 * rtt_ms:
            clear(nic)
            raise RuntimeError(f"netem not effective: requested {rtt_ms} ms, measured {meas}")
    return res
