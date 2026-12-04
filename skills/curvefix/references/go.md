# Go crypto/tls

- `tls.X25519MLKEM768` (Go 1.24) is on by default when
  `Config.CurvePreferences` is nil. Go 1.26 adds `SecP256r1MLKEM768` and
  `SecP384r1MLKEM1024` to the default. Since 1.24 the order of
  `CurvePreferences` is ignored; its contents only decide what is enabled.
  Source: [Go 1.24 notes](https://go.dev/doc/go1.24), [Go 1.26 notes](https://go.dev/doc/go1.26).
- A non-nil `CurvePreferences` without the hybrid switches it off.

## The go.mod trap

The toolchain sets GODEBUG defaults from the main module's `go` line
([go.dev/doc/godebug](https://go.dev/doc/godebug)). `tlsmlkem` changed in 1.24
with old value 0, so a module declaring `go 1.23` or older makes and serves
classical connections only, even when built with Go 1.24 to 1.26, and even if
`CurvePreferences` names X25519MLKEM768 (Go 1.27 lets an explicit
`CurvePreferences` override it). This affects HTTP clients too, not only servers.

Tested on golang:1.26-alpine: `go 1.22` with no CurvePreferences gives X25519;
adding `godebug tlsmlkem=1` gives X25519MLKEM768; fixing only
`CurvePreferences` while leaving `go 1.22` still gives X25519.

## Fix

- `CurvePreferences: []tls.CurveID{tls.CurveP256}` gains `tls.X25519MLKEM768`,
  but only when the module's go line is 1.24+. Below that, `go vet` fails with
  "tls.X25519MLKEM768 requires go1.24 or later" (found on adnanh/webhook, which
  declares go 1.21), so curvefix reports the finding and leaves the edit until
  the go line is raised.
- On a module whose go line is 1.26+, the literal also gains
  `tls.SecP256r1MLKEM768` and `tls.SecP384r1MLKEM1024`. Those constants arrived
  in Go 1.26 ([api/go1.26.txt](https://github.com/golang/go/blob/master/api/go1.26.txt)).
  Tested 4 December 2026: a Go 1.25 toolchain fails with `undefined:
  tls.SecP256r1MLKEM768`, and a go line of 1.26+ makes older toolchains refuse
  to build, so the go line is the guarantee. go vet (Go 1.26.11) does not flag
  these two on older go lines, unlike `tls.X25519MLKEM768`. Since Go 1.24 the
  order inside `CurvePreferences` is ignored, so `--strongest` does not apply.
- `go.mod` with a go line below 1.24 gains `godebug tlsmlkem=1`. Bumping the go
  line also works but changes every other GODEBUG default, so it is a bigger
  change to review.
- Check: `go list -f '{{.DefaultGODEBUG}}' . | tr , '\n' | grep tlsmlkem`
  should print `tlsmlkem=1` or nothing.
- An explicit `godebug tlsmlkem=0` in go.mod is reported at any go line and
  never changed. In the one case found so far it is deliberate: OpenTofu's
  go.mod (go 1.27.4) sets it with a comment citing problems with AWS Firewall and GCP services when
  the default shipped. Ask why before proposing to remove it.
