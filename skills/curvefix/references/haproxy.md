# HAProxy

- `curves <list>` on `bind` and `server` lines, and the globals
  `ssl-default-bind-curves` / `ssl-default-server-curves` (used only when the
  line sets none). The string goes verbatim to `SSL_CTX_set1_curves_list`.
  Source: [configuration.txt](https://docs.haproxy.org/dev/configuration.html),
  [cfgparse-ssl.c](https://github.com/haproxy/haproxy/blob/master/src/cfgparse-ssl.c),
  [ssl_sock.c](https://github.com/haproxy/haproxy/blob/master/src/ssl_sock.c).

## Fix

`ssl-default-bind-curves X25519:P-256` becomes `ssl-default-bind-curves *X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024/*X25519:P-256`.

## Gotchas

- QUIC binds: HAProxy's built-in QUIC default already includes the hybrid; a
  `curves` setting on a QUIC bind replaces it.
- Builds against AWS-LC or other libraries accept different names; check
  `haproxy -vv`.
- Verify: `haproxy -c -f haproxy.cfg`, reload, then the `s_client` check.
