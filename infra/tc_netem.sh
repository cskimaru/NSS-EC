#!/usr/bin/env bash
# tc_netem.sh — latency emulation toward the Silo S3 host (3x MinIO on TrueNAS)
#
# The QUIC proxies (infra/quic_proxy.py) listen on loopback and reach MinIO
# over TCP at 133.16.241.50:9000 / 9010 / 9020. The delay is applied on the
# egress of the NIC that routes to that host, matched on destination IP and
# destination TCP port. Egress-only netem adds the configured delay to the RTT
# once, so `apply <rtt_ms>` sets delay = rtt_ms.
#
# Usage (root required):
#   sudo bash tc_netem.sh apply <rtt_ms> [jitter_ms]
#   sudo bash tc_netem.sh remove
#   bash tc_netem.sh status
#   bash tc_netem.sh verify          # time TCP connects to the three ports
#
# NIC is detected from the route to the server; override with NIC=<name>.
#
# Author: Noah Kimaru | Kyoto Institute of Technology | 2026
set -euo pipefail

SERVER_IP="133.16.241.50"
PORTS=(9000 9010 9020)   # AWS-Japan, GCP-APAC, Azure-US
NIC="${NIC:-$(ip -o route get "$SERVER_IP" | sed -n 's/.* dev \([^ ]*\).*/\1/p')}"
[ -n "$NIC" ] || { echo "cannot detect NIC for $SERVER_IP"; exit 1; }

apply() {
  local rtt=${1:?usage: apply <rtt_ms> [jitter_ms]} jit=${2:-0}
  tc qdisc del dev "$NIC" root 2>/dev/null || true
  tc qdisc add dev "$NIC" root handle 1: prio bands 4 priomap 3 3 3 3 3 3 3 3 3 3 3 3 3 3 3 3
  if [ "$jit" != "0" ]; then
    tc qdisc add dev "$NIC" parent 1:1 handle 10: netem delay "${rtt}ms" "${jit}ms"
  else
    tc qdisc add dev "$NIC" parent 1:1 handle 10: netem delay "${rtt}ms"
  fi
  for p in "${PORTS[@]}"; do
    tc filter add dev "$NIC" protocol ip parent 1: prio 1 u32 \
      match ip dst "$SERVER_IP"/32 match ip dport "$p" 0xffff flowid 1:1
  done
  echo "Applied ${rtt}ms on $NIC -> $SERVER_IP ports ${PORTS[*]}"
  verify
}

remove() { tc qdisc del dev "$NIC" root 2>/dev/null && echo "Removed." || echo "No rules."; }

status() { tc -s qdisc show dev "$NIC"; tc filter show dev "$NIC" parent 1:; }

verify() {
  python3 - "$SERVER_IP" "${PORTS[@]}" <<'PY'
import socket, sys, time, statistics
ip, ports = sys.argv[1], map(int, sys.argv[2:])
for p in ports:
    v = []
    for _ in range(5):
        t = time.perf_counter(); s = socket.create_connection((ip, p), 10); v.append((time.perf_counter()-t)*1000); s.close()
    print(f"  {ip}:{p} TCP connect median {statistics.median(v):.1f} ms")
PY
}

case "${1:-}" in
  apply) shift; apply "$@" ;;
  remove) remove ;;
  status) status ;;
  verify) verify ;;
  *) echo "Usage: $0 {apply <rtt_ms> [jitter_ms]|remove|status|verify}" ;;
esac
