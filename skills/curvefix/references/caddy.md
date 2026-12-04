# Caddy

- Caddy 2.10+ negotiates `x25519mlkem768` by default. The `curves` option in a
  `tls` block replaces the default list. Names are lowercase and
  space-separated; order is irrelevant.
  Source: [tls directive](https://caddyserver.com/docs/caddyfile/directives/tls#curves),
  [caddytls/values.go](https://github.com/caddyserver/caddy/blob/master/modules/caddytls/values.go),
  [v2.10.0 release](https://github.com/caddyserver/caddy/releases/tag/v2.10.0).

## Fix

`curves x25519 secp256r1` becomes `curves x25519mlkem768 x25519 secp256r1`,
or delete the line (Caddy recommends not changing the defaults).

Only `x25519mlkem768` is added. Checked 4 December 2026 against Caddy v2.11.9
(latest release, built with go 1.26.0): its `SupportedCurves` map in
[modules/caddytls/values.go](https://github.com/caddyserver/caddy/blob/v2.11.9/modules/caddytls/values.go)
accepts `x25519mlkem768`, `x25519`, `secp256r1`, `secp384r1` and `secp521r1`
only. Go 1.26 has the P-256 and P-384 hybrids, but Caddy's config does not
expose them, so writing `secp256r1mlkem768` would fail `caddy validate`.
`--strongest` does not change Caddy lists: their order is irrelevant.

## Gate and verify

`caddy version` 2.10+, `caddy validate`, reload, `s_client` check. Not yet
covered: `curves` in Caddy JSON config.
