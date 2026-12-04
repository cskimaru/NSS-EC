#!/usr/bin/env bash
# Generate the self-signed TLS certificate used by the QUIC proxies.
# The key and certificate are git-ignored: run this once on the testbed.
#
# Usage: bash infra/make_quic_cert.sh [proxy_ip ...]
#   e.g. bash infra/make_quic_cert.sh 133.16.241.50 127.0.0.1
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
IPS=("${@:-127.0.0.1}")
SAN=$(printf "IP:%s," "${IPS[@]}"); SAN=${SAN%,}
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -keyout "$DIR/quic_proxy.key" -out "$DIR/quic_proxy.crt" \
  -subj "/CN=nss-ec-quic-proxy" -addext "subjectAltName=$SAN"
chmod 600 "$DIR/quic_proxy.key"
echo "Wrote $DIR/quic_proxy.crt and quic_proxy.key (SAN: $SAN)"
