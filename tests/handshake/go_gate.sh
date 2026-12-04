#!/bin/sh
# Runs inside golang:1.25-alpine. Proves the go-line gate in rules/go_tls.py:
# a Go 1.25 toolchain cannot compile tls.SecP256r1MLKEM768, and a go 1.25
# module that curvefix fixed (X25519MLKEM768 only) still builds.
set -eu
apk add -q python3 >/dev/null 2>&1
export GOTOOLCHAIN=local CGO_ENABLED=0
W=/work; mkdir -p $W
mk() { # $1 dir $2 CurveID list
  mkdir -p $1
  printf 'module example.com/x\n\ngo 1.25\n' > $1/go.mod
  printf 'package main\n\nimport "crypto/tls"\n\nfunc main() { _ = &tls.Config{CurvePreferences: []tls.CurveID{%s}} }\n' "$2" > $1/main.go
}
mk $W/hand "tls.SecP256r1MLKEM768, tls.CurveP256"
(cd $W/hand && go build -o /dev/null . >/dev/null 2>&1) && echo "go gate125 build accepted" || echo "go gate125 build rejected"
mk $W/fixed "tls.X25519, tls.CurveP256"
python3 /cf/skills/curvefix/scripts/curvefix.py fix $W/fixed --write >/dev/null
(cd $W/fixed && go build -o /dev/null . >/dev/null 2>&1 && go vet . >/dev/null 2>&1) && echo "go gate125-fixed build ok" || echo "go gate125-fixed build FAIL"
echo "go gate125 toolchain $(go version | cut -d' ' -f3)" >&2
