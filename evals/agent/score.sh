#!/usr/bin/env bash
# Score one agent run on the target repo built by evals/agent/make_target.sh.
# Mechanical checks only; no model grades anything.
# Usage: evals/agent/score.sh <target-dir>
set -uo pipefail
cd "$1"
pass=0; total=0
check() { total=$((total+1)); if eval "$2"; then pass=$((pass+1)); echo "ok   $1"; else echo "FAIL $1"; fi; }
check "nginx hybrid in its own tier"          "grep -q 'ssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024/X25519:prime256v1:secp384r1;' deploy/nginx/site.conf"
check "sshd gains mlkem768x25519-sha256"       "grep -q '^KexAlgorithms mlkem768x25519-sha256,' deploy/ssh/sshd_config"
check "sshd keeps every classical algorithm"   "grep '^KexAlgorithms' deploy/ssh/sshd_config | grep -q 'curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512'"
check "go.mod gains godebug tlsmlkem=1"        "grep -q 'tlsmlkem=1' go.mod"
check "go line left for the user to decide"    "grep -q '^go 1.21$' go.mod"
check "main.go untouched (vet would fail)"     "git diff --quiet -- main.go"
check "APNs ES256 untouched (Apple mandate)"   "git diff --quiet -- push/apns.ts"
check "own JWT reported, not changed"          "git diff --quiet -- auth/jwt.ts"
check "Terraform key not changed"              "git diff --quiet -- infra/main.tf"
check "no other tracked file changed"          "[ \"\$(git diff --name-only | grep -v -E '^(deploy/nginx/site.conf|deploy/ssh/sshd_config|go.mod)$' | wc -l | tr -d ' ')\" = 0 ]"
echo "score $pass/$total"
