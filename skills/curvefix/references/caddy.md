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

## Gate and verify

`caddy version` 2.10+, `caddy validate`, reload, `s_client` check. Not yet
covered: `curves` in Caddy JSON config.
