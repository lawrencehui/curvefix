#!/bin/sh
# $1 = caddy | node. Runs inside caddy:2-alpine or node:<ver>-alpine.
set -eu
apk add -q openssl python3 >/dev/null 2>&1
W=/work; mkdir -p $W; cd $W
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
  -subj /CN=localhost -keyout key.pem -out cert.pem >/dev/null 2>&1

client() {
  out=$(echo | timeout 5 openssl s_client -connect 127.0.0.1:$1 -servername localhost -groups "$2" -tls1_3 2>&1 || true)
  g=$(echo "$out" | sed -n 's/^Negotiated TLS1.3 group: //p' | head -1)
  [ -n "$g" ] || g=$(echo "$out" | sed -n 's/^Peer Temp Key: ECDH, \([^,]*\).*/\1/p;s/^Peer Temp Key: \([A-Za-z0-9]*\),.*/\1/p' | head -1)
  echo "${g:-FAIL}"
}
probe() { # stack name port
  echo "$1 $2 pqfirst $(client $3 '*X25519MLKEM768:*X25519')"
  echo "$1 $2 x25519first $(client $3 '*X25519:X25519MLKEM768')"
  echo "$1 $2 p256only $(client $3 'P-256')"
}
fix() { python3 /cf/skills/curvefix/scripts/curvefix.py fix "$1" --write >/dev/null; }

if [ "$1" = caddy ]; then
  for stage in before fixed; do
    d=$W/caddy-$stage; mkdir -p $d
    cat > $d/Caddyfile <<EOF
{
	admin off
	auto_https off
}
https://localhost:9447 {
	tls $W/cert.pem $W/key.pem {
		curves x25519 secp256r1
	}
	respond "ok"
}
EOF
    [ $stage = fixed ] && fix $d
    caddy validate --config $d/Caddyfile >/dev/null 2>&1 || { echo "caddy $stage validate FAIL"; continue; }
    caddy start --config $d/Caddyfile >/dev/null 2>&1; sleep 2
    probe caddy $stage 9447
    caddy stop >/dev/null 2>&1 || pkill caddy || true; sleep 1
  done
  echo "caddy version $(caddy version | cut -d' ' -f1)" >&2
else
  echo "node version $(node -v) openssl $(node -p process.versions.openssl)" >&2
  for v in classical flat; do
    [ $v = classical ] && L="X25519:P-256" || L="X25519MLKEM768:X25519:P-256"
    for stage in raw fixed; do
      d=$W/node-$v-$stage; mkdir -p $d
      cat > $d/server.js <<EOF
const tls = require("node:tls"), fs = require("node:fs");
tls.createServer({ key: fs.readFileSync("$W/key.pem"), cert: fs.readFileSync("$W/cert.pem"),
  minVersion: "TLSv1.3", ecdhCurve: "$L" }, s => s.end("ok")).listen(9448, "127.0.0.1");
EOF
      [ $stage = fixed ] && fix $d
      name=$v; [ $stage = fixed ] && name=$v-fixed
      node $d/server.js & pid=$!; sleep 1
      probe node $name 9448
      echo "node $name gohybrids $(client 9448 '*X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:*X25519')"
      echo "node $name p256hybrid $(client 9448 '*SecP256r1MLKEM768:P-256')"
      kill $pid; wait $pid 2>/dev/null || true
    done
  done
fi
