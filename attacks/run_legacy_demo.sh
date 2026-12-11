#!/usr/bin/env bash
# Runs the MITM demo against the legacy v1 protocol, all in one terminal.
# The real server gets a random free port (the legacy server has no SO_REUSEADDR, so a fixed port fails if you re-run quickly).
set -euo pipefail
cd "$(dirname "$0")/.."
UP=$(python3 -c "import socket; s = socket.socket(); s.bind(('127.0.0.1', 0)); print(s.getsockname()[1])")
HPQ_PORT=$UP python legacy/server.py > /tmp/hpq_server.log 2>&1 &  S=$!
sleep 2
HPQ_UPSTREAM_PORT=$UP python attacks/mitm_legacy.py > /tmp/hpq_mitm.log 2>&1 &  M=$!
sleep 2
python legacy/client.py > /tmp/hpq_client.log 2>&1 || true
wait $M || true
kill $S 2>/dev/null || true
echo "=== MITM ===";   cat /tmp/hpq_mitm.log
echo "=== REAL SERVER SAW ==="; grep "decrypted" /tmp/hpq_server.log
echo "=== CLIENT SAW ===";      grep "reply" /tmp/hpq_client.log
