#!/bin/sh
# Runs inside golang:1.26-alpine. Builds a tiny TLS server in several module
# shapes, before and after `curvefix fix --write`, and records the group that
# openssl s_client negotiates. Proves two things:
#   1. a classical CurvePreferences literal switches ML-KEM off, and the fix
#      turns it back on;
#   2. a go.mod with `go 1.22` switches ML-KEM off even with a Go 1.26
#      toolchain, and fixing CurvePreferences alone is not enough.
set -eu
apk add -q openssl python3 >/dev/null 2>&1
export GOTOOLCHAIN=local GOFLAGS=-mod=mod CGO_ENABLED=0
W=/work; mkdir -p $W; cd $W
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
  -subj /CN=localhost -keyout key.pem -out cert.pem >/dev/null 2>&1

mkmod() { # $1 dir $2 go-line $3 CurvePreferences line (or empty)
  mkdir -p $1
  printf 'module example.com/srv\n\ngo %s\n' "$2" > $1/go.mod
  cat > $1/main.go <<EOF
package main

import (
	"crypto/tls"
	"net/http"
)

func main() {
	srv := &http.Server{Addr: "127.0.0.1:9446", TLSConfig: &tls.Config{
		MinVersion: tls.VersionTLS13,
		$3
	}}
	srv.ListenAndServeTLS("$W/cert.pem", "$W/key.pem")
}
EOF
}

client() {
  out=$(echo | timeout 5 openssl s_client -connect 127.0.0.1:9446 -groups "$1" -tls1_3 2>&1 || true)
  g=$(echo "$out" | sed -n 's/^Negotiated TLS1.3 group: //p' | head -1)
  [ -n "$g" ] || g=$(echo "$out" | sed -n 's/^Peer Temp Key: ECDH, \([^,]*\).*/\1/p;s/^Peer Temp Key: \([A-Za-z0-9]*\),.*/\1/p' | head -1)
  echo "${g:-FAIL}"
}

run() { # $1 label $2 dir
  (cd $2 && go build -o srv . ) || { echo "go $1 build FAIL"; return; }
  $2/srv & pid=$!; sleep 1
  echo "go $1 pqfirst $(client '*X25519MLKEM768:*X25519')"
  echo "go $1 x25519first $(client '*X25519:X25519MLKEM768')"
  echo "go $1 p256only $(client 'P-256')"
  kill $pid; wait $pid 2>/dev/null || true
}

CP='CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},'
fix() { python3 /cf/skills/curvefix/scripts/curvefix.py fix "$@" --write >/dev/null; }

# A: modern go.mod, classical CurvePreferences
mkmod $W/a-before 1.25 "$CP"; run curvepref-before $W/a-before
cp -R $W/a-before $W/a-fixed; fix $W/a-fixed; run curvepref-fixed $W/a-fixed

# B: old go.mod, no CurvePreferences (library default)
mkmod $W/b-before 1.22 ""; run oldgomod-before $W/b-before
cp -R $W/b-before $W/b-fixed; fix $W/b-fixed; run oldgomod-fixed $W/b-fixed

# C: old go.mod with the hybrid named in CurvePreferences by hand: still
#    classical on Go 1.24 to 1.26, which is why the go.mod fix exists.
mkmod $W/c-curveonly 1.22 "CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},"
run both-curveonly $W/c-curveonly
# D: old go.mod and a classical CurvePreferences. curvefix fixes go.mod and
#    reports CurvePreferences (go vet rejects the constant below go 1.24); a
#    human raises the go line, re-runs curvefix, and the hybrid is on.
mkmod $W/d-before 1.22 "$CP"
cp -R $W/d-before $W/d-fixed; fix $W/d-fixed; run oldboth-fixonce $W/d-fixed
sed -i 's/^go 1.22$/go 1.24/' $W/d-fixed/go.mod; fix $W/d-fixed
(cd $W/d-fixed && go vet . ) && echo "go oldboth-bumped vet ok" >&2 || echo "go oldboth-bumped vet FAIL"
run both-fixed $W/d-fixed

# E: go 1.26 module, classical CurvePreferences. curvefix adds all three
#    hybrids (SecP256r1MLKEM768 and SecP384r1MLKEM1024 are Go 1.26 constants).
mkmod $W/e-before 1.26.0 "$CP"; run go126-before $W/e-before
echo "go go126-before p256hybrid $(cd $W/e-before && ./srv >/dev/null 2>&1 & p=$!; sleep 1; client '*SecP256r1MLKEM768:P-256'; kill $p)"
cp -R $W/e-before $W/e-fixed; fix $W/e-fixed
(cd $W/e-fixed && go vet . ) && echo "go go126-fixed vet ok" >&2 || echo "go go126-fixed vet FAIL"
grep -q 'tls.SecP384r1MLKEM1024' $W/e-fixed/main.go && echo "go go126-fixed constants all3" || echo "go go126-fixed constants MISSING"
run go126-fixed $W/e-fixed
echo "go go126-fixed p256hybrid $(cd $W/e-fixed && ./srv >/dev/null 2>&1 & p=$!; sleep 1; client '*SecP256r1MLKEM768:P-256'; kill $p)"

# F: on a go 1.25 module curvefix adds only X25519MLKEM768 (go_gate.sh proves
#    a Go 1.25 toolchain cannot compile the other two).
grep -q 'SecP256r1MLKEM768' $W/a-fixed/main.go && echo "go curvepref-fixed constants WRONG" || echo "go curvepref-fixed constants x25519only"

