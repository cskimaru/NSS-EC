#!/usr/bin/env bash
# Start the three QUIC proxies ON THE STORAGE HOST (133.16.241.50), so that the
# QUIC leg is the one that crosses the tc-shaped network. Each proxy forwards to
# its local MinIO/SeaweedFS S3 port. Credentials come from config/secrets.yaml.
#
# Usage (on the storage host, from the repo root):
#   bash infra/make_quic_cert.sh 133.16.241.50     # once
#   bash infra/start_quic_proxies.sh
# Stop: kill $(cat /tmp/quic_proxy_*.pid)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
python3 - <<'PY' | while read -r NAME QPORT S3PORT BUCKET AK SK; do
from nssec import config
cfg = config.load()
for c in cfg["csps"]:
    cr = config.credentials(cfg, "csps", c["name"])
    print(c["name"], c["quic_port"], c["s3_port"], c["bucket"], cr["access_key"], cr["secret_key"])
PY
  PIDFILE="/tmp/quic_proxy_${QPORT}.pid"
  if [[ -f "$PIDFILE" ]] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
    echo "  $NAME QUIC :$QPORT already running"; continue
  fi
  python3 infra/quic_proxy.py --quic-host 0.0.0.0 --quic-port "$QPORT" \
    --s3-url "http://127.0.0.1:${S3PORT}" --bucket "$BUCKET" \
    --access-key "$AK" --secret-key "$SK" > "/tmp/quic_proxy_${QPORT}.log" 2>&1 &
  echo $! > "$PIDFILE"
  echo "  $NAME QUIC :$QPORT -> S3 127.0.0.1:$S3PORT bucket=$BUCKET pid=$!"
done
