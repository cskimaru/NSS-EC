#!/usr/bin/env bash
# Re-run the failed NSS-EC tests (T03, T05-T13) on the host.
# Usage:  bash ~/nss-ec/rerun_failed.sh
set -e
PY=~/nss_env/bin/python3
cd ~/nss-ec

echo "[1/4] Installing requirements into nss_env (aioquic was missing)"
$PY -m pip install -q -r requirements.txt
$PY -c "import aioquic, boto3, zfec; print('  deps OK')"

echo "[2/4] Starting SeaweedFS"
cd infra
if command -v docker-compose >/dev/null; then docker-compose up -d; else docker compose up -d; fi
cd ..

echo "[3/4] Waiting for S3 endpoints 8333/8334/8335"
for i in $(seq 1 30); do
  up=0
  for p in 8333 8334 8335; do
    code=$(curl -s -o /dev/null -w "%{http_code}" http://localhost:$p || true)
    [ "$code" != "000" ] && up=$((up+1))
  done
  [ $up -eq 3 ] && { echo "  all 3 endpoints up"; break; }
  sleep 2
done
[ $up -eq 3 ] || { echo "  endpoints not up after 60s - check: docker logs nss-aws"; exit 1; }

echo "[4/4] Running tests in background -> results/run_all_log_rerun.txt"
nohup $PY run_all.py --only T03,T05,T06,T07,T08,T09,T10,T11,T12,T13 \
  > results/run_all_log_rerun.txt 2>&1 &
echo "  PID: $!"
echo "  Watch: tail -f ~/nss-ec/results/run_all_log_rerun.txt"
