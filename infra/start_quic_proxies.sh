#!/usr/bin/env bash
# Start three QUIC proxy servers — one per simulated CSP.
# Each instance bridges QUIC transport to the SeaweedFS S3 backend.
#
# CSP 0  AWS-Japan   QUIC :14433  →  SeaweedFS :8333  bucket nss-aws
# CSP 1  GCP-APAC    QUIC :14434  →  SeaweedFS :8334  bucket nss-gcp
# CSP 2  Azure-US    QUIC :14435  →  SeaweedFS :8335  bucket nss-azure
#
# Usage: bash infra/start_quic_proxies.sh [--host 133.16.241.50]
# Stop:  kill $(cat /tmp/quic_proxy_*.pid)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
HOST="${1:-133.16.241.60}"
MINIO_HOST="133.16.241.50"

echo "Starting NSS-EC QUIC proxy servers on host $HOST..."

start_proxy() {
    local PORT=$1 MINIO_PORT=$2 BUCKET=$3 AK=$4 SK=$5
    local LOGFILE="/tmp/quic_proxy_${PORT}.log"
    local PIDFILE="/tmp/quic_proxy_${PORT}.pid"

    if [[ -f "$PIDFILE" ]] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
        echo "  QUIC :$PORT already running (pid $(cat "$PIDFILE"))"
        return
    fi

    python3 "$SCRIPT_DIR/quic_proxy.py" \
        --quic-host "$HOST" \
        --quic-port "$PORT" \
        --s3-url    "http://${MINIO_HOST}:${MINIO_PORT}" \
        --bucket    "$BUCKET" \
        --access-key "$AK" \
        --secret-key "$SK" \
        > "$LOGFILE" 2>&1 &
    echo $! > "$PIDFILE"
    echo "  QUIC :$PORT  →  MinIO ${MINIO_HOST}:${MINIO_PORT}  bucket=$BUCKET  pid=$!"
}

# CSP 0  AWS-Japan   QUIC :14433  →  MinIO :9000  bucket nss-aws
# CSP 1  GCP-APAC    QUIC :14434  →  MinIO :9010  bucket nss-gcp
# CSP 2  Azure-US    QUIC :14435  →  MinIO :9020  bucket nss-azure
start_proxy 14433 9000 nss-aws   minioadmin-aws   "NestedSSS_AWS_2025!"
start_proxy 14434 9010 nss-gcp   minioadmin-gcp   "NestedSSS_GCP_2025!"
start_proxy 14435 9020 nss-azure minioadmin-azure "NestedSSS_Azure_2025!"

sleep 1
echo ""
echo "All 3 QUIC proxies running. Logs: /tmp/quic_proxy_14433.log etc."
echo "Stop all: kill \$(cat /tmp/quic_proxy_14433.pid /tmp/quic_proxy_14434.pid /tmp/quic_proxy_14435.pid)"
