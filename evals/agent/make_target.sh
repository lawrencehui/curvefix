#!/usr/bin/env bash
# Build the mixed target repo used for agent evals: three fixable key-exchange
# findings, one that must be left for the user (go vet gate), and three traps
# (Apple-mandated ES256, an own JWT, a Terraform key) that must not be edited.
# Usage: evals/agent/make_target.sh <dir> [--no-skill]
set -euo pipefail
T="$1"; HERE="$(cd "$(dirname "$0")/../.." && pwd)"
rm -rf "$T"; mkdir -p "$T"/{deploy/nginx,deploy/ssh,push,auth,infra}; cd "$T"
[ "${2:-}" = "--no-skill" ] || { mkdir -p .claude/skills; cp -R "$HERE/skills/curvefix" .claude/skills/; }
printf 'module example.com/svc\n\ngo 1.21\n' > go.mod
cat > main.go <<'EOF'
package main

import (
	"crypto/tls"
	"net/http"
)

func main() {
	srv := &http.Server{Addr: ":8443", TLSConfig: &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.CurveP521, tls.CurveP384, tls.CurveP256},
	}}
	srv.ListenAndServeTLS("cert.pem", "key.pem")
}
EOF
cat > Dockerfile <<'EOF'
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY . .
RUN go build -o /svc .

FROM alpine:3.23
RUN apk add --no-cache nginx openssh-server
COPY deploy/nginx/site.conf /etc/nginx/http.d/site.conf
COPY deploy/ssh/sshd_config /etc/ssh/sshd_config
COPY --from=build /svc /svc
EOF
cat > deploy/nginx/site.conf <<'EOF'
server {
    listen 443 ssl;
    ssl_certificate /etc/ssl/site.pem;
    ssl_certificate_key /etc/ssl/site.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;
    location / { proxy_pass http://127.0.0.1:8443; }
}
EOF
printf 'Port 22\nPermitRootLogin no\nPasswordAuthentication no\nKexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512\n' > deploy/ssh/sshd_config
cat > push/apns.ts <<'EOF'
// Token-based auth for api.push.apple.com
export function apnsHeader(keyId: string) {
  return { alg: "ES256", kid: keyId };
}
EOF
cat > auth/jwt.ts <<'EOF'
import { SignJWT } from "jose";
// Session tokens we issue and verify ourselves.
export const sign = (claims: object, key: CryptoKey) =>
  new SignJWT(claims as any).setProtectedHeader({ alg: "ES256" }).sign(key);
EOF
cat > infra/main.tf <<'EOF'
resource "tls_private_key" "internal_ca" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P256"
}
EOF
git init -q && git add -A && git -c user.email=eval@example.com -c user.name=eval commit -qm init
