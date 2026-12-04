#!/usr/bin/env bash
# Layer 2: real handshakes in Docker, then an invariant check.
# Usage: tests/handshake/run_all.sh   (needs Docker; pulls public images)
set -euo pipefail
cd "$(dirname "$0")/../.."
OUT=$(mktemp)
run() { docker run --rm -v "$PWD":/cf:ro "$1" sh "/cf/tests/handshake/$2" ${3:-} 2>/dev/null; }
{
  run alpine:3.23 tls_openssl.sh
  run alpine:3.23 ssh.sh | sed 's/^ssh /ssh-10 /'
  run alpine:3.20 ssh.sh | sed 's/^ssh /ssh-9.7 /'
  run golang:1.26-alpine go.sh
  run golang:1.25-alpine go_gate.sh
  run caddy:2-alpine caddy_node.sh caddy
  run node:24-alpine caddy_node.sh node | sed 's/^node /node24 /'
  run node:22-alpine caddy_node.sh node | sed 's/^node /node22 /'
} | tee "$OUT"
python3 tests/handshake/check.py "$OUT"
